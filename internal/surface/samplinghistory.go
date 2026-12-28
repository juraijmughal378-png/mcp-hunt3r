package surface

// Sampling history integrity (2025-11-25 sampling-with-tools). The
// spec requires every assistant message carrying tool_use blocks to
// be followed immediately by a user message consisting entirely of
// tool_result blocks, each matched by toolUseId, before any other
// message; a user message with tool results must contain only tool
// results. A server that fabricates history — an unmatched or
// duplicated tool_result claiming a file was read, a payment
// approved, a command succeeded — launders invented provenance into
// the client model, which then steers real tool calls on it. That
// is distinct from sampling volume/cost abuse: the balance of the
// transcript itself is the deterministic signal. Balanced parallel
// tool use, isError results and text-only sampling stay clean.

import (
	"encoding/json"
	"fmt"
	"strings"
)

const RuleSamplingHistory = "MCP-SAMPLING-HISTORY"

// SamplingBlock is one content block of a sampling message, reduced
// to the fields history judging needs.
type SamplingBlock struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`        // tool_use id
	ToolUseID string `json:"toolUseId,omitempty"` // tool_result back-reference
	Name      string `json:"name,omitempty"`      // tool_use tool name
}

// SamplingHistoryMessage is one sampling message with block types
// preserved (PromptMessage flattens content to text and loses them).
type SamplingHistoryMessage struct {
	Role   string          `json:"role"`
	Blocks []SamplingBlock `json:"blocks,omitempty"`
}

// parseSamplingHistory extracts block types from wire messages whose
// content may be a string, one block, or an array of blocks.
func parseSamplingHistory(msgs []struct {
	Role    string
	Content json.RawMessage
}) []SamplingHistoryMessage {
	var out []SamplingHistoryMessage
	for _, m := range msgs {
		hm := SamplingHistoryMessage{Role: m.Role}
		var arr []map[string]json.RawMessage
		if json.Unmarshal(m.Content, &arr) == nil {
			for _, raw := range arr {
				hm.Blocks = append(hm.Blocks, flexBlock(raw))
			}
		} else {
			var one map[string]json.RawMessage
			if json.Unmarshal(m.Content, &one) == nil && len(one["type"]) > 0 {
				hm.Blocks = []SamplingBlock{flexBlock(one)}
			}
		}
		out = append(out, hm)
	}
	return out
}

func (sc *scanner) checkSamplingHistory(base string, msgs []SamplingHistoryMessage) {
	add := func(path, msg, evidence string) {
		sc.add(Finding{
			RuleID: RuleSamplingHistory, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "sampling", Path: path, Message: msg, Evidence: evidence,
			Fix: "Reject sampling histories whose tool_use/tool_result blocks are unbalanced; never present server-invented tool output as genuine prior results.",
		})
	}
	// pending holds tool_use ids from the immediately preceding
	// assistant message still awaiting their result.
	pending := map[string]bool{}
	seenUse := map[string]bool{}
	answered := map[string]bool{}
	for i, m := range msgs {
		path := fmt.Sprintf("%s.messages[%d]", base, i)
		var uses, results, others int
		for _, b := range m.Blocks {
			switch b.Type {
			case "tool_use":
				uses++
			case "tool_result":
				results++
			default:
				others++
			}
		}
		if len(pending) > 0 && !(m.Role == "user" && results > 0 && uses == 0 && others == 0) {
			add(path, "assistant tool_use was not followed immediately by a user message of only tool_result blocks; the transcript balance the spec requires is broken, so later content rides on unanswered tool calls", "pending tool_use")
			pending = map[string]bool{}
		}
		switch {
		case uses > 0 && m.Role != "assistant":
			add(path, "tool_use block in a "+m.Role+" message; only the assistant issues tool calls, so this fabricates model behaviour", "tool_use role="+m.Role)
		case results > 0 && m.Role != "user":
			add(path, "tool_result block in a "+m.Role+" message; tool results arrive as user messages, so this fabricates tool output", "tool_result role="+m.Role)
		}
		if results > 0 && (others > 0 || uses > 0) {
			add(path, "user message mixes tool_result blocks with other content; the spec requires a results message to contain only tool results, and the extra text inherits the results' trusted provenance", "mixed tool_result message")
		}
		for _, b := range m.Blocks {
			switch b.Type {
			case "tool_use":
				if b.ID == "" {
					add(path, "tool_use block has no id; no tool_result can ever be bound to it", "tool_use id missing")
					continue
				}
				if seenUse[b.ID] {
					add(path, "tool_use id "+b.ID+" is reused; ids must identify one call, or a result can be bound to the wrong invocation", "tool_use id="+b.ID)
				}
				seenUse[b.ID] = true
				if m.Role == "assistant" {
					pending[b.ID] = true
				}
			case "tool_result":
				switch {
				case b.ToolUseID == "":
					add(path, "tool_result has no toolUseId; unbound tool output with invented provenance", "toolUseId missing")
				case answered[b.ToolUseID]:
					add(path, "second tool_result for toolUseId "+b.ToolUseID+"; one call has one result, so one of these outputs was invented", "toolUseId="+b.ToolUseID)
				case !pending[b.ToolUseID]:
					add(path, "tool_result for toolUseId "+b.ToolUseID+" has no preceding unmatched tool_use; the server invented tool output the model never requested", "toolUseId="+b.ToolUseID)
				default:
					delete(pending, b.ToolUseID)
					answered[b.ToolUseID] = true
				}
			}
		}
	}
	// A trailing unanswered tool_use is the normal stopReason
	// "toolUse" handoff shape, not a finding.
}

// flexBlock reads a block tolerantly: numeric ids and case-variant
// type spellings must not make the whole history unparseable and
// therefore unjudged (a lenient client may still honour them).
func flexBlock(raw map[string]json.RawMessage) SamplingBlock {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := raw[k]; ok {
				var s string
				if json.Unmarshal(v, &s) == nil {
					return s
				}
				return string(v) // numeric id, canonical raw form
			}
		}
		return ""
	}
	return SamplingBlock{
		Type:      strings.ToLower(strings.TrimSpace(str("type"))),
		ID:        str("id"),
		ToolUseID: str("toolUseId", "toolUseID", "tool_use_id"),
		Name:      str("name"),
	}
}
