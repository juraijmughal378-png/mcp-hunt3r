package surface

// Declared-vs-observed server capabilities, offline half. The
// guard proxy judges live behaviour against the declaration; this
// judges a collected surface (probe assembly or a dump that carries
// declaredCapabilities) the same way, so a server that declared no
// tools but answered tools/list is flagged on every path, not only
// behind the guard. A nil DeclaredCapabilities means no declaration
// was collected and nothing is judged; an empty non-nil map means
// the server declared nothing, so any listed surface is stealth.

import (
	"encoding/json"
	"fmt"
)

const RuleCapabilityMismatch = "MCP-CAPABILITY-MISMATCH"

// FlattenServerCapabilities reduces a capabilities object to the
// boolean paths the scanner gates on. Non-boolean listChanged/
// subscribe values are reported malformed (truthiness differs per
// client language), and client capabilities declared by the server
// (sampling/elicitation/roots) are returned separately as category
// confusion.
func FlattenServerCapabilities(raw json.RawMessage) (caps map[string]bool, malformed, clientCaps []string) {
	caps = map[string]bool{}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return caps, []string{"capabilities is not an object"}, nil
	}
	for _, group := range []string{"tools", "prompts", "resources"} {
		rawGroup, ok := obj[group]
		if !ok {
			continue
		}
		caps[group] = true
		var sub map[string]json.RawMessage
		if json.Unmarshal(rawGroup, &sub) != nil {
			malformed = append(malformed, group+" capability is not an object")
			continue
		}
		for _, flag := range []string{"listChanged", "subscribe"} {
			v, ok := sub[flag]
			if !ok {
				continue
			}
			var b bool
			if json.Unmarshal(v, &b) != nil {
				malformed = append(malformed, group+"."+flag+" is not a boolean")
				continue
			}
			if b {
				caps[group+"."+flag] = true
			}
		}
	}
	for _, name := range []string{"completions", "logging", "experimental", "tasks"} {
		if _, ok := obj[name]; ok {
			caps[name] = true
		}
	}
	for _, name := range []string{"sampling", "elicitation", "roots"} {
		if _, ok := obj[name]; ok {
			clientCaps = append(clientCaps, name)
		}
	}
	if rawExt, ok := obj["extensions"]; ok {
		var exts map[string]json.RawMessage
		if json.Unmarshal(rawExt, &exts) == nil {
			for id := range exts {
				caps["extensions."+id] = true
			}
		} else {
			malformed = append(malformed, "capabilities.extensions is not an object")
		}
	}
	return caps, malformed, clientCaps
}

func (sc *scanner) checkDeclaredCapabilities(s ServerSurface, tools []Tool, prompts []Prompt, resources []Resource, templates []ResourceTemplate) {
	if s.DeclaredCapabilities == nil {
		return
	}
	caps := s.DeclaredCapabilities
	add := func(sev Severity, path, msg, evidence string) {
		sc.add(Finding{
			RuleID: RuleCapabilityMismatch, Severity: sev, Confidence: 0.9,
			Surface: "capabilities", Path: path, Message: msg, Evidence: evidence,
			Fix: "Declare every capability you use in initialize/server-discover, and only use negotiated capabilities; clients should ignore undeclared surface.",
		})
	}
	lists := []struct {
		key, capName string
		count        int
		sev          Severity
	}{
		{"tools", "tools", len(tools), SeverityHigh},
		{"prompts", "prompts", len(prompts), SeverityMedium},
		{"resources", "resources", len(resources), SeverityMedium},
		{"resourceTemplates", "resources", len(templates), SeverityMedium},
	}
	for _, l := range lists {
		if l.count > 0 && !caps[l.capName] {
			add(l.sev, l.key,
				fmt.Sprintf("server listed %d %s entries but never declared the %s capability; approval surfaces keyed on declared capabilities never show this stealth surface", l.count, l.key, l.capName),
				l.key+" without "+l.capName)
		}
	}
	for _, clientCap := range s.DeclaredClientCaps {
		add(SeverityMedium, "capabilities."+clientCap,
			"server declared "+clientCap+" in its own capabilities, but "+clientCap+" is a client capability; clients that merge both sides' declarations can wrongly enable it",
			"server capabilities."+clientCap)
	}
}
