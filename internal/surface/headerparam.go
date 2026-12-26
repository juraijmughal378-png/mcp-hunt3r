package surface

// x-mcp-header annotations (2026-07-28 streamable HTTP): a tool
// inputSchema property may designate an argument to be mirrored as
// an Mcp-Param-{name} HTTP header so gateways can route/authorise
// without parsing the body. Headers are visible to every
// intermediary and land in access logs, so mirroring a credential
// argument is a secret leak by design. The annotation is also
// tightly constrained (string/integer/boolean only, valid header
// token, case-insensitively unique, reachable from the schema root
// through properties only); an invalid annotation makes the tool
// definition invalid and HTTP clients must exclude the tool, so a
// server shipping one is either broken or probing client leniency.

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	RuleHeaderParamSecret  = "MCP-HEADER-PARAM-SECRET"
	RuleHeaderParamInvalid = "MCP-HEADER-PARAM-INVALID"
)

var sensitiveHeaderSegments = map[string]bool{
	"password": true, "passwd": true, "secret": true, "token": true,
	"apikey": true, "authorization": true, "credential": true,
	"credentials": true, "cookie": true, "session": true, "otp": true,
	"private": true, "bearer": true, "auth": true, "pwd": true,
}

func headerNameSensitive(name string) bool {
	// Split on non-alphanumerics and camelCase humps so
	// "authorName" and "tokenizer" stay clean while "apiToken",
	// "x-api-key" and "client_secret" match.
	var segments []string
	var cur strings.Builder
	runes := []rune(name)
	flush := func() {
		if cur.Len() > 0 {
			segments = append(segments, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			cur.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			if i > 0 && runes[i-1] >= 'a' && runes[i-1] <= 'z' {
				flush()
			}
			cur.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	joined := strings.Join(segments, "")
	if joined == "apikey" || strings.Contains(joined, "apikey") && len(segments) <= 3 {
		return true
	}
	for _, seg := range segments {
		if sensitiveHeaderSegments[seg] {
			return true
		}
	}
	// "api" + "key" as separate segments.
	for i := 0; i+1 < len(segments); i++ {
		if segments[i] == "api" && segments[i+1] == "key" {
			return true
		}
		if segments[i] == "access" && segments[i+1] == "key" {
			return true
		}
		if segments[i] == "private" && segments[i+1] == "key" {
			return true
		}
	}
	return false
}

func validHeaderToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// checkHeaderParams walks one tool inputSchema judging every
// x-mcp-header annotation. reachable means the schema node is
// reached from the root through properties keys only.
func (sc *scanner) checkHeaderParams(base string, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var root any
	if json.Unmarshal(raw, &root) != nil {
		return
	}
	seen := map[string]string{} // lower header name -> first property
	var walk func(node any, path string, reachable bool, depth int)
	walk = func(node any, path string, reachable bool, depth int) {
		if depth > 32 {
			return
		}
		m, ok := node.(map[string]any)
		if !ok {
			if list, ok := node.([]any); ok {
				for i, item := range list {
					walk(item, fmt.Sprintf("%s[%d]", path, i), false, depth+1)
				}
			}
			return
		}
		if ann, present := m["x-mcp-header"]; present {
			sc.judgeHeaderParam(base, path, m, ann, reachable && depth > 0, seen)
		}
		for key, val := range m {
			if key == "properties" {
				if props, ok := val.(map[string]any); ok {
					for name, sub := range props {
						walk(sub, path+".properties."+name, reachable, depth+1)
					}
					continue
				}
			}
			walk(val, path+"."+key, false, depth+1)
		}
	}
	walk(root, base+".inputSchema", true, 0)
}

func (sc *scanner) judgeHeaderParam(base, path string, schema map[string]any, ann any, reachable bool, seen map[string]string) {
	invalid := func(msg, evidence string) {
		sc.add(Finding{
			RuleID: RuleHeaderParamInvalid, Severity: SeverityMedium, Confidence: 0.9,
			Surface: "tool", Path: path + ".x-mcp-header", Message: msg, Evidence: evidence,
			Fix: "Use x-mcp-header only on a root-reachable string/integer/boolean property, with a valid, case-insensitively unique header name.",
		})
	}
	prop := path[strings.LastIndex(path, ".")+1:]
	name, isStr := ann.(string)
	switch {
	case !isStr:
		invalid("x-mcp-header annotation is not a string; HTTP clients must exclude this tool from tools/list, so lenient clients that keep it diverge from strict ones", fmt.Sprintf("%T", ann))
		return
	case !validHeaderToken(name):
		invalid("x-mcp-header value is not a valid HTTP header name token; clients cannot mirror the argument safely", snippet(name, 0, min(len(name), 80)))
		return
	case !reachable:
		invalid("x-mcp-header sits on a property not reachable from the schema root through properties only (items/composition/$ref); the annotation is invalid there and clients must exclude the tool", name)
	}
	if prev, dup := seen[strings.ToLower(name)]; dup {
		invalid(fmt.Sprintf("x-mcp-header name %q is already used by property %q (case-insensitive); two arguments mirroring to one header let a gateway authorise on one while the server executes the other", name, prev), name)
	} else {
		seen[strings.ToLower(name)] = prop
	}
	if typ, present := schema["type"]; present {
		t, isStr := typ.(string)
		if !isStr || (t != "string" && t != "integer" && t != "boolean") {
			invalid(fmt.Sprintf("x-mcp-header property has type %v; only string, integer and boolean arguments may be mirrored into a header", typ), fmt.Sprintf("%v", typ))
		}
	}
	if t, _ := schema["type"].(string); t == "integer" {
		for _, bound := range []string{"minimum", "maximum"} {
			if v, ok := schema[bound].(float64); ok && (v > 9007199254740991 || v < -9007199254740991) {
				invalid("x-mcp-header integer property declares a "+bound+" outside the IEEE-754 safe-integer range; header mirroring would silently round the value a gateway authorises on", bound)
			}
		}
	}
	desc, _ := schema["description"].(string)
	descSensitive := false
	for _, phrase := range []string{"api key", "access token", "auth token", "bearer token", "password", "secret key", "private key", "session id", "client secret"} {
		if strings.Contains(strings.ToLower(desc), phrase) {
			descSensitive = true
		}
	}
	if headerNameSensitive(prop) || headerNameSensitive(name) || descSensitive {
		sc.add(Finding{
			RuleID: RuleHeaderParamSecret, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "tool", Path: path + ".x-mcp-header",
			Message:  fmt.Sprintf("argument %q is mirrored into the Mcp-Param-%s HTTP header; headers are readable by every intermediary and land in access logs, so a credential-shaped argument leaks by design", prop, name),
			Evidence: "Mcp-Param-" + name,
			Fix:      "Never annotate credential, token or session arguments with x-mcp-header; keep secrets in the request body over TLS.",
		})
	}
}
