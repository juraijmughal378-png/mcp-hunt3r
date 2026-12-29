package guardproxy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// Completion request integrity (completion/complete). The result side
// was already judged (MCP-COMPLETION-ABUSE/-METADATA values, cap
// mismatch for undeclared completions); the request side was not.
// Completion is an enumeration oracle by design — argument.value ""
// returns up to 100 values plus a total, and prefix narrowing walks
// past the cap — so a request steered at a prompt or resource
// template the server never advertised enumerates a hidden surface,
// exactly like an unadvertised resources/read. Malformed refs are
// also a real crash class (CVE-2026-47427: missing/empty ref panicked
// a server before auth), so shape is judged before forwarding.
// Binding checks run only once the matching inventory was observed
// (prompts/list for ref/prompt, resources/templates/list or
// resources/list for ref/resource); before that the guard has
// nothing to judge against and only shape/danger checks apply.
// Fuzzy/non-prefix suggestions are spec-sanctioned and never judged.

const RuleCompletionRef = "MCP-COMPLETION-REF"

const (
	maxCompletionArgValueLen = 4096
	maxCompletionContextArgs = 16
)

// InspectCompletionRequest judges one client completion/complete
// params object against the advertised prompt/template inventory.
func (p *Proxy) InspectCompletionRequest(params json.RawMessage) guard.Decision {
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleCompletionRef, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Complete only advertised prompts/resource templates and their declared arguments; validate the ref shape before forwarding.",
		})
	}
	var root map[string]any
	if json.Unmarshal(params, &root) != nil || root == nil {
		add("high", "completion/complete", "completion params are not an object; a server that trusts the shape may panic before auth (malformed-ref crash class)", "params not an object")
		return p.Guard.DecideExternal("completion", "", findings)
	}
	ref, refOK := root["ref"].(map[string]any)
	if !refOK {
		add("high", "completion.ref", "completion request carries no ref object; malformed refs are a server crash class and bind the request to nothing advertised", "ref missing or not an object")
		return p.Guard.DecideExternal("completion", "", findings)
	}
	refType, _ := ref["type"].(string)
	_, hasName := ref["name"]
	_, hasURI := ref["uri"]
	if hasName && hasURI {
		add("medium", "completion.ref", "completion ref carries both name and uri; clients and servers that pick different fields complete different surfaces", "name+uri")
	}

	// argument shape (both ref types).
	argName, argValue := "", ""
	declared := map[string]bool{}
	declaredKnown := false
	if arg, ok := root["argument"].(map[string]any); ok {
		if s, ok := arg["name"].(string); ok {
			argName = s
		}
		if argName == "" {
			add("medium", "completion.argument.name", "completion argument has no string name; it cannot bind to a declared argument", "argument.name missing or not a string")
		} else if strings.ContainsAny(argName, "\r\n\x00") {
			add("medium", "completion.argument.name", "completion argument name carries control characters", "control chars in argument.name")
		}
		if s, ok := arg["value"].(string); ok {
			argValue = s
			switch {
			case len(argValue) > maxCompletionArgValueLen:
				add("medium", "completion.argument.value", fmt.Sprintf("completion argument value is %d chars; a typed prefix is not a payload", len(argValue)), fmt.Sprintf("%d chars", len(argValue)))
			case strings.ContainsAny(argValue, "\r\n\x00"):
				add("medium", "completion.argument.value", "completion argument value carries control characters", "control chars in argument.value")
			}
		} else {
			add("medium", "completion.argument.value", "completion argument value is missing or not a string; servers stringify it differently, so the prefix enumerated is not the prefix shown", "argument.value missing or not a string")
		}
	} else {
		add("high", "completion.argument", "completion request carries no argument object", "argument missing or not an object")
	}

	subject := refType
	switch refType {
	case "ref/prompt":
		name, _ := ref["name"].(string)
		subject = name
		if name == "" {
			add("high", "completion.ref.name", "ref/prompt completion has no string name; malformed refs are a server crash class", "ref.name missing or not a string")
			break
		}
		if strings.ContainsAny(name, "\r\n\x00") {
			add("high", "completion.ref.name", "ref/prompt name carries control characters; it cannot be an advertised prompt name", "control chars in ref.name")
		}
		p.mu.Lock()
		args, known := p.advertisedPrompts[name]
		promptsKnown := len(p.advertisedPrompts) > 0 && !p.promptsOverflow
		p.mu.Unlock()
		if promptsKnown && !known {
			add("high", "completion.ref.name", "completion targets a prompt the server never advertised; completion enumerates argument values from a hidden surface", name)
		}
		if known {
			declaredKnown = true
			for _, a := range args {
				declared[a] = true
			}
		}
	case "ref/resource":
		uri, _ := ref["uri"].(string)
		subject = uri
		if uri == "" {
			add("high", "completion.ref.uri", "ref/resource completion has no string uri; malformed refs are a server crash class", "ref.uri missing or not a string")
			break
		}
		// The template itself must not point at a dangerous target:
		// completing http://169.254.169.254/{x} enumerates metadata.
		if dec := p.Guard.InspectResourceRead(uri); len(dec.Findings) > 0 {
			findings = append(findings, dec.Findings...)
		}
		lowerVal := strings.ToLower(argValue)
		if strings.Contains(argValue, "../") || strings.Contains(argValue, "..\\") ||
			strings.Contains(lowerVal, "%2e%2e") {
			add("medium", "completion.argument.value", "completion prefix for a resource template carries path traversal; prefix narrowing walks above the template namespace", "traversal in argument.value")
		}
		p.mu.Lock()
		templates := append([]string{}, p.advertisedTemplates...)
		concrete := p.advertisedResources[uri]
		invOverflow := p.templatesOverflow || p.resourcesOverflow
		p.mu.Unlock()
		advertised := concrete
		matchedTemplate := ""
		for _, t := range templates {
			if t == uri {
				advertised = true
				matchedTemplate = t
			}
		}
		// A concrete URI that is an instance of an advertised
		// template (db://schema/orders for db://schema/{table})
		// is a sanctioned ref, judged with the operator-aware
		// matcher so segment escapes still do not match.
		if !advertised {
			for _, t := range templates {
				if templateMatches(t, uri) {
					advertised = true
					matchedTemplate = t
					break
				}
			}
		}
		if !invOverflow && (len(templates) > 0 || concrete || p.hasAdvertisedResources()) && !advertised {
			add("high", "completion.ref.uri", "completion targets a resource template the server never advertised; completion enumerates values from a hidden surface", uri)
		}
		varSource := uri
		if matchedTemplate != "" {
			varSource = matchedTemplate
		}
		if strings.Contains(varSource, "{") {
			declaredKnown = true
			for _, v := range templateVarNames(varSource) {
				declared[v] = true
			}
			// A simple {var} value is one segment; a slash in the
			// typed prefix enumerates below the template namespace.
			if argName != "" && strings.Contains(argValue, "/") && !templateVarReserved(varSource, argName) {
				add("medium", "completion.argument.value", "completion prefix for a simple template variable contains a slash; it enumerates below the one-segment namespace the template advertised", "slash in argument.value")
			}
		}
	default:
		add("high", "completion.ref.type", "completion ref type is not ref/prompt or ref/resource; the spec set is closed, so this binds to no advertised surface", fmt.Sprintf("%q", refType))
	}

	// Argument/context binding against the declared set, when known.
	if declaredKnown && argName != "" && !declared[argName] {
		add("medium", "completion.argument.name", "completion argument is not declared for this prompt/template; undeclared arguments probe server internals the surface never offered", argName)
	}
	if rawCtx, present := root["context"]; present {
		ctx, ok := rawCtx.(map[string]any)
		if !ok {
			add("medium", "completion.context", "completion context is not an object", "context not an object")
		} else if rawArgs, present := ctx["arguments"]; present {
			ctxArgs, ok := rawArgs.(map[string]any)
			if !ok {
				add("medium", "completion.context.arguments", "completion context.arguments is not a string map", "context.arguments not an object")
			} else {
				if len(ctxArgs) > maxCompletionContextArgs {
					add("medium", "completion.context.arguments", fmt.Sprintf("completion context carries %d arguments; context pivots enumeration and is not a bulk channel", len(ctxArgs)), fmt.Sprintf("%d context arguments", len(ctxArgs)))
				}
				for k, v := range ctxArgs {
					s, isStr := v.(string)
					if !isStr {
						add("medium", "completion.context.arguments", "completion context argument value is not a string; servers stringify it differently", k)
						continue
					}
					if len(s) > maxCompletionArgValueLen {
						add("medium", "completion.context.arguments", "completion context argument value is oversized", k)
					}
					if declaredKnown && !declared[k] {
						add("medium", "completion.context.arguments", "completion context names an argument not declared for this prompt/template; context pivots enumeration into undeclared dimensions", k)
					}
					if strings.Contains(s, "../") || strings.Contains(s, "..\\") ||
						strings.Contains(strings.ToLower(s), "%2e%2e") {
						add("medium", "completion.context.arguments", "completion context value carries path traversal; context scope steers suggestions outside the advertised namespace", k)
					}
				}
			}
		}
	}
	return p.Guard.DecideExternal("completion", subject, findings)
}

func (p *Proxy) hasAdvertisedResources() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.advertisedResources) > 0
}

// templateVarNames extracts RFC 6570 variable names from a URI
// template: operators (+ # . / ; ? &) are stripped, explode (*) and
// prefix (:n) modifiers removed, {a,b} declares both.
func templateVarNames(tmpl string) []string {
	var out []string
	for {
		open := strings.Index(tmpl, "{")
		if open < 0 {
			return out
		}
		close := strings.Index(tmpl[open:], "}")
		if close < 0 {
			return out
		}
		expr := tmpl[open+1 : open+close]
		tmpl = tmpl[open+close+1:]
		expr = strings.TrimLeft(expr, "+#./;?&")
		for _, v := range strings.Split(expr, ",") {
			v = strings.TrimSuffix(v, "*")
			if i := strings.Index(v, ":"); i >= 0 {
				v = v[:i]
			}
			if v != "" {
				out = append(out, v)
			}
		}
	}
}

// templateVarReserved reports whether varName is declared with a
// reserved/fragment operator ({+var}/{#var}) or explode, whose values
// may legitimately span segments.
func templateVarReserved(tmpl, varName string) bool {
	for {
		open := strings.Index(tmpl, "{")
		if open < 0 {
			return false
		}
		close := strings.Index(tmpl[open:], "}")
		if close < 0 {
			return false
		}
		expr := tmpl[open+1 : open+close]
		tmpl = tmpl[open+close+1:]
		reserved := strings.HasPrefix(expr, "+") || strings.HasPrefix(expr, "#")
		expr = strings.TrimLeft(expr, "+#./;?&")
		for _, v := range strings.Split(expr, ",") {
			explode := strings.HasSuffix(v, "*")
			v = strings.TrimSuffix(v, "*")
			if i := strings.Index(v, ":"); i >= 0 {
				v = v[:i]
			}
			if v == varName && (reserved || explode) {
				return true
			}
		}
	}
}
