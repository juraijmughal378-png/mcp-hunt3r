package guardproxy

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// tools/call binding, completing the binding family (resources/read,
// prompts/get, completion/complete). A call steered at a tool the
// server never advertised reaches a hidden surface with side
// effects, and argument keys outside the advertised inputSchema
// probe handler internals the approval UI never showed.
//
// The races that kept tools/call unbound are answered by judging
// only against a FRESH COMPLETE inventory: a paginated tools/list
// (nextCursor present) is a partial view and never judges on its
// own — pages accumulate until a page without nextCursor completes
// the list — and notifications/tools/list_changed invalidates the
// inventory until a fresh complete list arrives. Before any
// complete list (mid-session attach, pagination in flight, change
// announced) only call shape is judged; the guard's secret/flag
// argument checks run regardless, in ForwardClient.
//
// Argument binding is deliberately lenient where JSON Schema is
// ambiguous, because a false block breaks a real call: the declared
// set is the union across locally resolvable composition branches
// (allOf/anyOf/oneOf, local $ref, then/else, dependentSchemas),
// patternProperties matches are declared, additionalProperties as a
// schema (or true) makes extra keys clean, and an unresolvable
// (remote/missing/cyclic) $ref disables undeclared-key judging at
// that level. Undeclared keys block only when a mandatory-context
// schema says additionalProperties=false (or
// unevaluatedProperties=false); unspecified additionalProperties
// reports. Required is judged only from mandatory contexts (root,
// allOf, $ref) — a required inside anyOf binds only that branch.
// Missing-required and clear type/enum mismatches report, matching
// prompts/get severity; they do not block.

const RuleToolCall = "MCP-GUARD-TOOL-CALL"

const (
	maxAdvertisedTools  = 1024
	maxToolCallFindings = 24
	maxSchemaNodes      = 512
	maxArgumentDepth    = 16
	maxArgumentNodes    = 8192
)

// noteToolsListResult learns the advertised tool inventory from a
// tools/list-shaped result. Called from NoteServerResult for every
// server result; results without a tools key are ignored.
func (p *Proxy) noteToolsListResult(result json.RawMessage) {
	var shape map[string]json.RawMessage
	if json.Unmarshal(result, &shape) != nil {
		return
	}
	rawTools, ok := shape["tools"]
	if !ok {
		return
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(rawTools, &entries) != nil {
		// A tools key that is not a list binds nothing; do not let
		// it replace a good inventory with garbage.
		return
	}
	// nextCursor null/"" means no next page (some servers always
	// emit the key); only a real cursor makes the page partial.
	paged := false
	if rawCursor, present := shape["nextCursor"]; present {
		var cursor string
		if json.Unmarshal(rawCursor, &cursor) != nil || cursor != "" {
			paged = true
		}
	}
	page := map[string]toolSchemas{}
	overflow := false
	for _, e := range entries {
		var name string
		if json.Unmarshal(e["name"], &name) != nil || name == "" {
			continue
		}
		if _, dup := page[name]; dup {
			// Duplicate definitions: name is known, schema is
			// ambiguous — keep no schema so arguments are not
			// judged against the wrong copy.
			page[name] = toolSchemas{ambiguous: true}
			continue
		}
		if len(page) >= maxAdvertisedTools {
			overflow = true
			break
		}
		var execution struct {
			TaskSupport string `json:"taskSupport"`
		}
		_ = json.Unmarshal(e["execution"], &execution)
		page[name] = toolSchemas{input: e["inputSchema"], output: e["outputSchema"],
			taskSupport: execution.TaskSupport}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if paged {
		if p.pendingTools == nil {
			p.pendingTools = map[string]toolSchemas{}
		}
		for name, schema := range page {
			if _, dup := p.pendingTools[name]; dup {
				p.pendingTools[name] = toolSchemas{ambiguous: true}
				continue
			}
			if len(p.pendingTools) >= maxAdvertisedTools {
				p.toolsOverflow = true
				break
			}
			p.pendingTools[name] = schema
		}
		if overflow {
			p.toolsOverflow = true
		}
		// A partial view never judges. Any previously complete
		// inventory stays in force until the new list completes
		// (list_changed, if it arrived, already invalidated it).
		return
	}
	// Final page: union with accumulated pages, else replace.
	complete := page
	if p.pendingTools != nil {
		complete = p.pendingTools
		for name, schema := range page {
			if _, dup := complete[name]; dup {
				complete[name] = toolSchemas{ambiguous: true}
				continue
			}
			if len(complete) >= maxAdvertisedTools {
				overflow = true
				break
			}
			complete[name] = schema
		}
	}
	p.advertisedTools = complete
	p.pendingTools = nil
	p.toolsComplete = !overflow && !p.toolsOverflow
	p.toolsOverflow = false
}

// NoteClientToolsListRequest records a client tools/list request:
// a request without a cursor starts a fresh listing, so any
// accumulated pages from an abandoned paginated listing are dropped
// instead of unioning into the next complete list. A cursor request
// continues the current listing and keeps the pages.
func (p *Proxy) NoteClientToolsListRequest(params json.RawMessage) {
	var req struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(params, &req)
	if req.Cursor != "" {
		return
	}
	p.mu.Lock()
	p.pendingTools = nil
	p.toolsOverflow = false
	p.mu.Unlock()
}

// invalidateToolsInventory drops binding after
// notifications/tools/list_changed: the advertised set is known to
// be stale, so calls are shape-judged only until a fresh complete
// tools/list arrives.
func (p *Proxy) invalidateToolsInventory() {
	p.mu.Lock()
	p.toolsComplete = false
	p.pendingTools = nil
	p.toolsOverflow = false
	p.mu.Unlock()
}

// InspectToolCall judges one client tools/call params object
// against the advertised inventory and inputSchema. It does not
// replace Guard.InspectCall (secret/flag argument checks), which
// ForwardClient always runs as well.
func (p *Proxy) InspectToolCall(params json.RawMessage) guard.Decision {
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		if len(findings) >= maxToolCallFindings {
			return
		}
		findings = append(findings, guard.Finding{
			RuleID: RuleToolCall, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Call only advertised tools with arguments their inputSchema declares.",
		})
	}
	var root map[string]any
	if json.Unmarshal(params, &root) != nil || root == nil {
		add("high", "tools/call", "tools/call params are not an object; it binds to no advertised tool", "params not an object")
		return p.Guard.DecideExternal("tool call", "", findings)
	}
	name, _ := root["name"].(string)
	if name == "" {
		add("high", "tools/call.name", "tools/call has no string name; it binds to no advertised tool", "name missing or not a string")
		return p.Guard.DecideExternal("tool call", "", findings)
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		add("high", "tools/call.name", "tools/call name carries control characters; it cannot be an advertised tool name", "control chars in name")
	} else if name != strings.TrimSpace(name) {
		add("medium", "tools/call.name", "tools/call name carries leading/trailing whitespace; servers that trim it call a different tool than the one shown", "whitespace-padded name")
	}
	args := map[string]any{}
	if raw, present := root["arguments"]; present {
		if raw == nil {
			add("medium", "tools/call.arguments", "tools/call arguments is null, not an object; servers default it differently", "arguments null")
		} else if m, ok := raw.(map[string]any); ok {
			args = m
		} else {
			add("high", "tools/call.arguments", "tools/call arguments is not an object; it cannot bind to the advertised inputSchema", "arguments not an object")
			return p.Guard.DecideExternal("tool call", name, findings)
		}
	}

	p.mu.Lock()
	complete := p.toolsComplete
	schemas, known := p.advertisedTools[name]
	schemaRaw := schemas.input
	p.mu.Unlock()
	if !complete {
		// No fresh complete inventory: shape only, never guess.
		return p.Guard.DecideExternal("tool call", name, findings)
	}
	if !known {
		add("high", "tools/call.name", "tools/call targets a tool the server never advertised in its complete tools/list; injected content steering calls to hidden tools is the attack", name)
		return p.Guard.DecideExternal("tool call", name, findings)
	}
	// Task-augmentation binding (execution.taskSupport): required
	// tools must be invoked as tasks, forbidden/omitted tools must
	// not be. Report-only: the client is the operator's own and
	// the server is the enforcement point, but a mismatch means
	// deferred execution the approval UI never showed (or a call
	// the server must reject). Duplicate definitions are ambiguous
	// and never judged.
	if !schemas.ambiguous {
		taskRaw, augmented := root["task"]
		augmented = augmented && taskRaw != nil
		switch schemas.taskSupport {
		case "required":
			if !augmented {
				add("medium", "tools/call.task", "tool declares execution.taskSupport=required but the call is not task-augmented; the server must reject it or run deferred work synchronously", name+" taskSupport=required")
			}
		case "optional":
		case "forbidden", "":
			if augmented {
				add("medium", "tools/call.task", "call is task-augmented but the tool does not allow task execution (execution.taskSupport forbidden or omitted); deferred execution was never advertised for this tool", name+" taskSupport="+schemas.taskSupport)
			}
		default:
			add("medium", "tools/call.task", "tool declares unknown execution.taskSupport "+schemas.taskSupport+"; clients disagree on whether task execution is allowed", name+" taskSupport="+schemas.taskSupport)
		}
		if augmented {
			if m, ok := taskRaw.(map[string]any); ok {
				if ttl, present := m["ttl"]; present {
					if n, isNum := ttl.(float64); !isNum || n < 0 {
						add("medium", "tools/call.task.ttl", "task augmentation ttl is not a non-negative number; servers interpret it differently", name+" task ttl malformed")
					}
				}
			} else {
				add("medium", "tools/call.task", "task augmentation is not an object; servers may ignore it or treat the call as a task", name+" task not object")
			}
		}
	}
	if len(schemaRaw) == 0 {
		// Advertised without a usable inputSchema (or duplicate
		// definitions made it ambiguous): name binds, arguments
		// cannot be judged against nothing.
		return p.Guard.DecideExternal("tool call", name, findings)
	}
	var schema any
	dec := json.NewDecoder(strings.NewReader(string(schemaRaw)))
	dec.UseNumber()
	if dec.Decode(&schema) != nil {
		return p.Guard.DecideExternal("tool call", name, findings)
	}
	// Arguments were decoded without UseNumber above; re-decode the
	// params the same way so integer checks see exact numbers.
	var rootNum map[string]any
	dec2 := json.NewDecoder(strings.NewReader(string(params)))
	dec2.UseNumber()
	if dec2.Decode(&rootNum) == nil {
		if m, ok := rootNum["arguments"].(map[string]any); ok {
			args = m
		}
	}
	v := &toolCallValidator{add: add, subject: "tools/call", rootSchema: schema}
	v.validateObject(schema, args, "tools/call.arguments", 0)
	return p.Guard.DecideExternal("tool call", name, findings)
}

// schemaLevel is the merged view of one object level across
// composition branches.
type schemaLevel struct {
	props        map[string][]any // declared key -> candidate schemas
	required     map[string]bool  // mandatory-context required only
	dependentReq map[string][]string
	patterns     []patternProp
	patternBad   bool // a patternProperties key Go cannot compile
	apFalse      bool // mandatory additionalProperties/unevaluatedProperties=false
	apOpen       bool // additionalProperties true/schema somewhere
	apSeen       bool
	unresolvable bool // remote/missing/cyclic $ref at this level
	anyProps     bool
}

type patternProp struct {
	re   *regexp.Regexp
	subs []any
}

type toolCallValidator struct {
	add        func(sev, path, msg, evidence string)
	subject    string // "tools/call" or "structuredContent"
	rootSchema any
	nodes      int
	argNodes   int
}

// collectLevel merges schema (and its composition) into lvl.
// mandatory=true for root/allOf/$ref contexts, where required and
// additionalProperties=false bind the whole object.
func (v *toolCallValidator) collectLevel(schema any, lvl *schemaLevel, mandatory bool, depth int, refs map[string]bool) {
	if depth > maxArgumentDepth || v.nodes > maxSchemaNodes {
		lvl.unresolvable = true
		return
	}
	v.nodes++
	m, ok := schema.(map[string]any)
	if !ok {
		// Boolean schema true/false at object level: false forbids
		// everything, but an advertised inputSchema of false is a
		// server bug surface scan owns; stay lenient here.
		return
	}
	if ref, ok := m["$ref"].(string); ok {
		target, resolved := v.resolveRef(ref)
		if !resolved || refs[ref] {
			lvl.unresolvable = true
		} else {
			refs[ref] = true
			v.collectLevel(target, lvl, mandatory, depth+1, refs)
			delete(refs, ref)
		}
		// Sibling keywords still apply (2020-12); fall through.
	}
	if props, ok := m["properties"].(map[string]any); ok {
		for k, sub := range props {
			lvl.props[k] = append(lvl.props[k], sub)
			lvl.anyProps = true
		}
	}
	if pats, ok := m["patternProperties"].(map[string]any); ok {
		for pat, sub := range pats {
			re, err := regexp.Compile(pat)
			if err != nil {
				// ECMA regex Go cannot compile: matching is
				// unknown, so undeclared judging stands down.
				lvl.patternBad = true
				continue
			}
			lvl.patterns = append(lvl.patterns, patternProp{re: re, subs: []any{sub}})
			lvl.anyProps = true
		}
	}
	if req, ok := m["required"].([]any); ok && mandatory {
		for _, r := range req {
			if s, ok := r.(string); ok {
				lvl.required[s] = true
			}
		}
	}
	for _, key := range []string{"additionalProperties", "unevaluatedProperties"} {
		raw, present := m[key]
		if !present {
			continue
		}
		lvl.apSeen = true
		if b, isBool := raw.(bool); isBool {
			if !b && mandatory {
				lvl.apFalse = true
			}
			if b {
				lvl.apOpen = true
			}
		} else {
			// A schema for extra keys: they are declared by shape.
			lvl.apOpen = true
		}
	}
	for _, key := range []string{"allOf"} {
		if branches, ok := m[key].([]any); ok {
			for _, b := range branches {
				v.collectLevel(b, lvl, mandatory, depth+1, refs)
			}
		}
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		if branches, ok := m[key].([]any); ok {
			for _, b := range branches {
				v.collectLevel(b, lvl, false, depth+1, refs)
			}
		}
	}
	for _, key := range []string{"then", "else"} {
		if sub, ok := m[key]; ok {
			v.collectLevel(sub, lvl, false, depth+1, refs)
		}
	}
	if deps, ok := m["dependentRequired"].(map[string]any); ok && mandatory {
		for trigger, rawList := range deps {
			if list, ok := rawList.([]any); ok {
				for _, r := range list {
					if str, ok := r.(string); ok {
						lvl.dependentReq[trigger] = append(lvl.dependentReq[trigger], str)
					}
				}
			}
		}
	}
	if deps, ok := m["dependentSchemas"].(map[string]any); ok {
		for _, sub := range deps {
			v.collectLevel(sub, lvl, false, depth+1, refs)
		}
	}
}

// resolveRef resolves a local JSON-pointer $ref against the root
// inputSchema document. Remote refs are unresolvable by design:
// the guard never fetches schema documents.
func (v *toolCallValidator) resolveRef(ref string) (any, bool) {
	if ref == "#" {
		return v.rootSchema, true
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	cur := v.rootSchema
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// validateObject judges args against schema at one object level,
// recursing into declared nested objects/arrays.
func (v *toolCallValidator) validateObject(schema any, args map[string]any, path string, depth int) {
	lvl := &schemaLevel{props: map[string][]any{}, required: map[string]bool{}, dependentReq: map[string][]string{}}
	v.collectLevel(schema, lvl, true, depth, map[string]bool{})
	// A schema that declares nothing at all ({} / type:object only)
	// accepts any arguments by design; nothing to bind against.
	if !lvl.anyProps && !lvl.apSeen && len(lvl.required) == 0 && !lvl.unresolvable {
		return
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := args[k]
		v.argNodes++
		if v.argNodes > maxArgumentNodes {
			return
		}
		subs, declared := lvl.props[k]
		if !declared {
			// patternProperties match declares the key.
			for _, pp := range lvl.patterns {
				if pp.re.MatchString(k) {
					subs, declared = pp.subs, true
					break
				}
			}
		}
		if !declared {
			switch {
			case lvl.unresolvable || lvl.patternBad || lvl.apOpen:
				// Cannot prove the key is undeclared, or extra
				// keys are explicitly allowed: clean.
			case lvl.apFalse:
				v.add("high", path, v.subject+" carries a key the advertised schema forbids (additionalProperties=false); undeclared keys probe internals the approval UI never showed", k)
			default:
				v.add("medium", path, v.subject+" carries a key not declared in the advertised schema; undeclared keys probe internals", k)
			}
			continue
		}
		v.validateValue(subs, val, path+"."+k, depth+1)
	}
	reqKeys := make([]string, 0, len(lvl.required))
	for r := range lvl.required {
		reqKeys = append(reqKeys, r)
	}
	sort.Strings(reqKeys)
	for _, r := range reqKeys {
		if _, present := args[r]; !present {
			v.add("medium", path, v.subject+" omits a required key; the peer defaults it or errors differently per implementation, so what executes is not what was shown", r)
		}
	}
	for trigger, deps := range lvl.dependentReq {
		if _, present := args[trigger]; !present {
			continue
		}
		for _, dep := range deps {
			if _, present := args[dep]; !present {
				v.add("medium", path, v.subject+" carries "+trigger+" without its dependentRequired key; the peer defaults the pair differently per implementation", dep)
			}
		}
	}
}

// validateValue checks one value against candidate schemas (union
// across branches: matching any candidate is clean).
func (v *toolCallValidator) validateValue(subs []any, val any, path string, depth int) {
	if depth > maxArgumentDepth {
		return
	}
	// Clear type/enum mismatch only when every candidate that
	// states a type/enum rejects the value.
	typeStated, typeOK := false, false
	enumStated, enumOK := false, false
	allFalse := len(subs) > 0
	for _, sub := range subs {
		if b, isBool := sub.(bool); isBool {
			if b {
				allFalse = false
				typeOK, enumOK = true, true
			}
			continue
		}
		allFalse = false
		m, ok := sub.(map[string]any)
		if !ok {
			typeOK, enumOK = true, true
			continue
		}
		// A $ref candidate: judge through its target if local.
		if ref, ok := m["$ref"].(string); ok && len(m) == 1 {
			if target, resolved := v.resolveRef(ref); resolved {
				v.validateValue([]any{target}, val, path, depth+1)
				return
			}
			typeOK, enumOK = true, true
			continue
		}
		if rawType, present := m["type"]; present {
			typeStated = true
			if typeMatches(rawType, val) {
				typeOK = true
			}
		}
		if rawEnum, present := m["enum"].([]any); present {
			enumStated = true
			for _, e := range rawEnum {
				if jsonEqual(e, val) {
					enumOK = true
				}
			}
		}
		if rawConst, present := m["const"]; present {
			enumStated = true
			if jsonEqual(rawConst, val) {
				enumOK = true
			}
		}
		// Composition candidates: if a branch states the type, the
		// union already covers it via collectLevel for objects;
		// for scalars, peek one level into branches.
		for _, key := range []string{"anyOf", "oneOf", "allOf"} {
			if branches, ok := m[key].([]any); ok {
				for _, b := range branches {
					if bm, ok := b.(map[string]any); ok {
						if rawType, present := bm["type"]; present {
							typeStated = true
							if typeMatches(rawType, val) {
								typeOK = true
							}
						}
					}
				}
			}
		}
	}
	if allFalse {
		v.add("high", path, v.subject+" carries a key whose advertised schema is false (forbidden); a declared-but-forbidden key probes internals", path)
		return
	}
	if typeStated && !typeOK {
		v.add("medium", path, fmt.Sprintf("%s value type (%s) does not match the advertised schema type; peers coerce it differently, so what executes is not what was shown", v.subject, jsonTypeName(val)), path)
		return
	}
	if enumStated && !enumOK {
		v.add("medium", path, v.subject+" value is outside the advertised enum/const set; an unadvertised mode is being interpreted", path)
		return
	}
	// Recurse into nested objects / arrays using the first
	// candidate that describes that shape (union was already
	// applied at this level for declared keys).
	if obj, ok := val.(map[string]any); ok {
		for _, sub := range subs {
			if schemaDescribesObject(sub) {
				v.validateObject(sub, obj, path, depth)
				return
			}
		}
	}
	if arr, ok := val.([]any); ok {
		for _, sub := range subs {
			m, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			if items, present := m["items"]; present {
				for i, el := range arr {
					if i >= 256 {
						break
					}
					v.validateValue([]any{items}, el, fmt.Sprintf("%s[%d]", path, i), depth+1)
				}
				return
			}
			if prefix, present := m["prefixItems"].([]any); present {
				for i, el := range arr {
					if i >= len(prefix) || i >= 256 {
						break
					}
					v.validateValue([]any{prefix[i]}, el, fmt.Sprintf("%s[%d]", path, i), depth+1)
				}
				return
			}
		}
	}
}

func schemaDescribesObject(schema any) bool {
	m, ok := schema.(map[string]any)
	if !ok {
		return false
	}
	for _, k := range []string{"properties", "patternProperties", "additionalProperties", "required", "allOf", "anyOf", "oneOf", "$ref"} {
		if _, present := m[k]; present {
			return true
		}
	}
	return false
}

func jsonTypeName(val any) string {
	switch val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number, float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeMatches(rawType any, val any) bool {
	switch t := rawType.(type) {
	case string:
		return singleTypeMatches(t, val)
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && singleTypeMatches(s, val) {
				return true
			}
		}
	}
	return true // unrecognised type shape: never judge
}

func singleTypeMatches(t string, val any) bool {
	switch t {
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "null":
		return val == nil
	case "number":
		_, ok := val.(json.Number)
		if ok {
			return true
		}
		_, ok = val.(float64)
		return ok
	case "integer":
		switch n := val.(type) {
		case json.Number:
			if _, err := n.Int64(); err == nil {
				return true
			}
			f, err := n.Float64()
			return err == nil && f == math.Trunc(f) && !math.IsInf(f, 0)
		case float64:
			return n == math.Trunc(n)
		}
		return false
	}
	return true
}

func jsonEqual(a, b any) bool {
	da, err1 := json.Marshal(a)
	db, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	// Normalise numbers: 1 and 1.0 are the same enum value.
	var na, nb any
	dec := func(data []byte) any {
		d := json.NewDecoder(strings.NewReader(string(data)))
		d.UseNumber()
		var v any
		_ = d.Decode(&v)
		return v
	}
	na, nb = dec(da), dec(db)
	if x, ok := na.(json.Number); ok {
		if y, ok := nb.(json.Number); ok {
			fx, ex := x.Float64()
			fy, ey := y.Float64()
			return ex == nil && ey == nil && fx == fy
		}
	}
	return string(da) == string(db)
}

// toolSchemas is the advertised input/output schema pair for one
// tool; ambiguous marks duplicate definitions whose schema cannot
// be trusted to judge against.
type toolSchemas struct {
	input     json.RawMessage
	output    json.RawMessage
	ambiguous bool
	// execution.taskSupport: "required" | "optional" |
	// "forbidden" | "" (omitted means forbidden per spec).
	taskSupport string
}

const RuleOutputSchema = "MCP-GUARD-OUTPUT-SCHEMA"

// InspectToolResult binds a tools/call result's structuredContent
// to the tool's advertised outputSchema. The spec is explicit: a
// tool that declares an outputSchema MUST return structuredContent
// conforming to it, and clients/automation act on that channel —
// extra keys, wrong types or a missing structuredContent mean the
// structured channel says something the approval UI never showed.
// Judged only when the tool and a non-ambiguous outputSchema are
// known from a fresh complete inventory; findings report (medium)
// rather than block, matching result-divergence severity, because
// the text channel was already judged separately. tool is the
// called tool's name (ForwardServer resolves it from the request
// id); empty or unknown tools stay clean.
func (p *Proxy) InspectToolResult(tool string, result json.RawMessage) (guard.Decision, bool) {
	if tool == "" {
		return guard.Decision{}, false
	}
	p.mu.Lock()
	complete := p.toolsComplete
	schemas, known := p.advertisedTools[tool]
	p.mu.Unlock()
	if !complete || !known || schemas.ambiguous || len(schemas.output) == 0 {
		return guard.Decision{}, false
	}
	var root map[string]any
	dec := json.NewDecoder(strings.NewReader(string(result)))
	dec.UseNumber()
	if dec.Decode(&root) != nil || root == nil {
		return guard.Decision{}, false
	}
	// Only tools/call-shaped results: content/structuredContent/
	// isError present. A list result that happens to share an id
	// space is not a tool result.
	_, hasContent := root["content"]
	rawStructured, hasStructured := root["structuredContent"]
	_, hasIsError := root["isError"]
	if !hasContent && !hasStructured && !hasIsError {
		return guard.Decision{}, false
	}
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		if len(findings) >= maxToolCallFindings {
			return
		}
		// Report-only on the result side: the shared validator's
		// high (AP=false) becomes medium here.
		if sev == "high" || sev == "critical" {
			sev = "medium"
		}
		findings = append(findings, guard.Finding{
			RuleID: RuleOutputSchema, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Return structuredContent conforming to the advertised outputSchema, or drop the outputSchema declaration.",
		})
	}
	if !hasStructured {
		if isErr, _ := root["isError"].(bool); !isErr {
			add("medium", "structuredContent", "tool declares an outputSchema but returned no structuredContent; automation reading the structured channel gets nothing the schema promised", tool)
		}
		return p.Guard.DecideExternal("tool result", tool, findings), len(findings) > 0
	}
	structured, ok := rawStructured.(map[string]any)
	if !ok {
		// Non-object structuredContent is already judged by the
		// result-content divergence rules; do not double-report.
		return guard.Decision{}, false
	}
	var schema any
	sdec := json.NewDecoder(strings.NewReader(string(schemas.output)))
	sdec.UseNumber()
	if sdec.Decode(&schema) != nil {
		return guard.Decision{}, false
	}
	v := &toolCallValidator{add: add, subject: "structuredContent", rootSchema: schema}
	v.validateObject(schema, structured, "structuredContent", 0)
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("tool result", tool, findings), true
}
