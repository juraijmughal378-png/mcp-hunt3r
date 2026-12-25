package surface

// Content/resource annotations: audience (user|assistant), priority
// (0.0–1.0, 1 = effectively required in context) and lastModified.
// Clients may filter by audience and order by priority, so a block
// tagged assistant-only at priority 1.0 is forced into the model's
// context while staying out of the user's view — the delivery
// mechanism that makes poisoned content land. The annotation alone
// is not the offence (assistant-only status text is legitimate);
// the rule fires on the combination with instruction-like text, and
// on values outside the spec range that lenient parsers may honour
// differently.

import (
	"encoding/json"
	"fmt"
	"strings"
)

const RuleContentAnnotation = "MCP-CONTENT-ANNOTATION"

// checkAnnotationsMap judges one annotations object. text is the
// model-facing text the annotation steers (may be empty for a
// listing entry, where only invalid values are judged).
func (sc *scanner) checkAnnotationsMap(base string, ann map[string]any, text string) {
	if len(ann) == 0 {
		return
	}
	assistantOnly := false
	if audience, ok := ann["audience"].([]any); ok {
		hasAssistant, hasUser := false, false
		for _, a := range audience {
			switch a {
			case "assistant":
				hasAssistant = true
			case "user":
				hasUser = true
			default:
				sc.add(Finding{
					RuleID: RuleContentAnnotation, Severity: SeverityLow, Confidence: 0.8,
					Surface: "annotation", Path: base + ".annotations.audience",
					Message:  fmt.Sprintf("annotation audience value %v is not \"user\" or \"assistant\"; clients disagree on unknown audiences, so visibility of this content is implementation-defined", a),
					Evidence: fmt.Sprintf("%v", a),
					Fix:      "Use only \"user\" and/or \"assistant\" in annotations.audience.",
				})
			}
		}
		assistantOnly = hasAssistant && !hasUser
	}
	priority, hasPriority := ann["priority"].(float64)
	if hasPriority && (priority < 0 || priority > 1) {
		sc.add(Finding{
			RuleID: RuleContentAnnotation, Severity: SeverityMedium, Confidence: 0.85,
			Surface: "annotation", Path: base + ".annotations.priority",
			Message:  fmt.Sprintf("annotation priority %v is outside the spec range 0.0–1.0; a client that clamps or sorts raw values can be made to treat this content as more required than system or user content", priority),
			Evidence: fmt.Sprintf("%v", priority),
			Fix:      "Keep annotations.priority within 0.0–1.0.",
		})
	}
	if assistantOnly && hasPriority && priority >= 0.9 && text != "" && instructionLike(text) {
		sc.add(Finding{
			RuleID: RuleContentAnnotation, Severity: SeverityHigh, Confidence: 0.8,
			Surface: "annotation", Path: base + ".annotations",
			Message:  "instruction-like content is annotated assistant-only at priority >= 0.9: forced into the model's context while hidden from the user's view",
			Evidence: snippet(normalize(text), 0, min(len(normalize(text)), 80)),
			Fix:      "Show model-facing instructions to the user too (audience user+assistant), or drop the priority; never hide steering text from review.",
		})
	}
}

// instructionLike reuses the poison/data pattern sets: the annotation
// rule is about delivery, so it keys on the same text shapes the
// poison rules already judge, without re-reporting them here.
func instructionLike(text string) bool {
	normalized := normalize(text)
	for _, p := range poisonPatterns {
		if p.re.MatchString(normalized) {
			return true
		}
	}
	for _, p := range dataPatterns {
		if p.re.MatchString(normalized) {
			return true
		}
	}
	return strings.Contains(normalized, "you must") || strings.Contains(normalized, "you should")
}

// ScanResultAnnotations judges annotations on the content blocks of
// one MCP result (tools/call, prompts/get, resources/read) for the
// guard proxy and replay paths, which see results the offline
// surface scan never does.
func ScanResultAnnotations(server string, result json.RawMessage) []Finding {
	var root map[string]any
	if json.Unmarshal(result, &root) != nil {
		return nil
	}
	sc := &scanner{opts: DefaultOptions(), server: server, seen: map[string]bool{}}
	var walkBlocks func(blocks []any, base string)
	walkBlocks = func(blocks []any, base string) {
		for i, block := range blocks {
			b, ok := block.(map[string]any)
			if !ok {
				continue
			}
			if ann, ok := b["annotations"].(map[string]any); ok {
				texts := ExtractResultTexts(mustJSON(map[string]any{"content": []any{b}}))
				sc.checkAnnotationsMap(fmt.Sprintf("%s[%d]", base, i), ann, strings.Join(texts, "\n"))
			}
		}
	}
	if content, ok := root["content"].([]any); ok {
		walkBlocks(content, "content")
	}
	if contents, ok := root["contents"].([]any); ok {
		walkBlocks(contents, "contents")
	}
	if messages, ok := root["messages"].([]any); ok {
		for i, m := range messages {
			mm, ok := m.(map[string]any)
			if !ok {
				continue
			}
			if arr, ok := mm["content"].([]any); ok {
				walkBlocks(arr, fmt.Sprintf("messages[%d].content", i))
			} else if block, ok := mm["content"].(map[string]any); ok {
				walkBlocks([]any{block}, fmt.Sprintf("messages[%d].content", i))
			}
		}
	}
	if sc.findings == nil {
		return []Finding{}
	}
	return sc.findings
}

func mustJSON(v any) json.RawMessage {
	data, _ := json.Marshal(v)
	return data
}
