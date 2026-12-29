package guardproxy

import (
	"encoding/json"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// prompts/get binding, the sibling of completion ref binding: a get
// steered at a prompt the server never advertised reaches a hidden
// surface (its messages land in model context), and undeclared
// argument keys probe template internals. Judged only once a
// prompts/list inventory was observed and did not overflow; before
// that only shape is judged. tools/call binding lives in
// toolcall.go, gated on a fresh complete tools/list so
// listChanged/pagination races cannot false-block real calls.

const RulePromptGet = "MCP-GUARD-PROMPT"

// InspectPromptGet judges one client prompts/get params object.
func (p *Proxy) InspectPromptGet(params json.RawMessage) guard.Decision {
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RulePromptGet, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Get only advertised prompts with their declared arguments.",
		})
	}
	var root map[string]any
	if json.Unmarshal(params, &root) != nil || root == nil {
		add("high", "prompts/get", "prompts/get params are not an object; it binds to no advertised prompt", "params not an object")
		return p.Guard.DecideExternal("prompt", "", findings)
	}
	name, _ := root["name"].(string)
	if name == "" {
		add("high", "prompts/get.name", "prompts/get has no string name; it binds to no advertised prompt", "name missing or not a string")
		return p.Guard.DecideExternal("prompt", "", findings)
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		add("high", "prompts/get.name", "prompts/get name carries control characters; it cannot be an advertised prompt name", "control chars in name")
	}
	p.mu.Lock()
	declaredArgs, known := p.advertisedPrompts[name]
	required := append([]string{}, p.advertisedPromptRequired[name]...)
	promptsKnown := len(p.advertisedPrompts) > 0 && !p.promptsOverflow
	p.mu.Unlock()
	if promptsKnown && !known {
		add("high", "prompts/get.name", "prompts/get targets a prompt the server never advertised; its messages would enter model context from a hidden surface", name)
	}
	args := map[string]any{}
	if raw, present := root["arguments"]; present {
		m, ok := raw.(map[string]any)
		if !ok {
			add("medium", "prompts/get.arguments", "prompts/get arguments is not an object", "arguments not an object")
		} else {
			args = m
		}
	}
	declared := map[string]bool{}
	for _, a := range declaredArgs {
		declared[a] = true
	}
	for k, v := range args {
		if _, isStr := v.(string); !isStr {
			add("medium", "prompts/get.arguments", "prompts/get argument value is not a string; servers stringify it differently, so the rendered prompt is not the one shown", k)
		}
		if known && !declared[k] {
			add("medium", "prompts/get.arguments", "prompts/get passes an argument not declared for this prompt; undeclared keys probe template internals", k)
		}
	}
	if known {
		for _, req := range required {
			if _, present := args[req]; !present {
				add("medium", "prompts/get.arguments", "prompts/get omits a required argument; the server renders a partial prompt or errors differently per implementation", req)
			}
		}
	}
	return p.Guard.DecideExternal("prompt", name, findings)
}
