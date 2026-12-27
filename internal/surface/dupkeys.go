package surface

// Duplicate JSON object keys are a parser differential: RFC 8259 says
// object names SHOULD be unique, and implementations disagree on the
// rest — Go, Python and JavaScript keep the last value, some parsers
// keep the first, and Go's struct decoder additionally matches keys
// case-insensitively. A message carrying two "method" (or "name",
// "uri", "arguments", "result") values can therefore be judged as one
// request by the guard and executed as another by the server, or show
// the client a benign result while a first-wins client acts on the
// poisoned one. The raw bytes are the only place this is visible:
// every decoded form has already silently picked a winner.
//
// Evidence carries the path and key name only, never values, so a
// duplicated credential-shaped field cannot leak through the finding.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const RuleDuplicateKey = "MCP-DUPLICATE-KEY"

const (
	maxDupKeyDepth    = 64
	maxDupKeyNodes    = 200000
	maxDupKeyFindings = 16
)

// dupSecurityKeys are keys whose duplicated value changes what a
// message means to a client, model or guard. A duplicate (or
// case-variant pair) of one of these is high severity; any other
// duplicate is medium — still a differential, but in data the
// protocol does not interpret.
var dupSecurityKeys = map[string]bool{
	"jsonrpc": true, "id": true, "method": true, "params": true,
	"result": true, "error": true, "name": true, "title": true,
	"uri": true, "uritemplate": true, "url": true, "arguments": true,
	"description": true, "inputschema": true, "outputschema": true,
	"annotations": true, "_meta": true, "capabilities": true,
	"serverinfo": true, "clientinfo": true, "tools": true,
	"prompts": true, "resources": true, "resourcetemplates": true,
	"content": true, "contents": true, "text": true, "role": true,
	"type": true, "mimetype": true, "action": true, "message": true,
	"messages": true, "instructions": true, "structuredcontent": true,
	"iserror": true, "nextcursor": true, "requeststate": true,
	"inputresponses": true, "inputrequests": true, "resulttype": true,
	"protocolversion": true, "supportedversions": true,
	"extensions": true, "elicitationid": true, "taskid": true,
	"status": true, "code": true, "data": true, "blob": true,
	"audience": true, "priority": true, "icons": true, "src": true,
	"command": true, "args": true, "env": true, "headers": true,
	"roots": true, "sampling": true, "elicitation": true,
}

// ScanDuplicateKeys walks raw JSON token by token and reports every
// object that repeats a key, exactly or as a case-variant pair
// ("method" beside "Method", which Go's decoder folds together while
// strict parsers treat as unrelated). Invalid JSON yields no
// findings: unparseable input is the caller's existing fail-closed
// decision, not this rule's.
func ScanDuplicateKeys(server string, raw []byte) []Finding {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	sc := &scanner{opts: DefaultOptions(), server: server, seen: map[string]bool{}}
	d := &dupKeyWalker{sc: sc}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	// Findings stand even if a later token is malformed or a cap
	// stops the walk: the duplicated key is in the bytes either way,
	// and unparseable input is separately fail-closed by callers.
	d.value(dec, "$", 0)
	return sc.findings
}

type dupKeyWalker struct {
	sc    *scanner
	nodes int
	err   error
}

func (d *dupKeyWalker) value(dec *json.Decoder, path string, depth int) {
	if d.err != nil || len(d.sc.findings) >= maxDupKeyFindings {
		return
	}
	d.nodes++
	if d.nodes > maxDupKeyNodes || depth > maxDupKeyDepth {
		d.err = fmt.Errorf("duplicate-key scan cap exceeded")
		return
	}
	tok, err := dec.Token()
	if err != nil {
		d.err = err
		return
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return // scalar: nothing nested
	}
	switch delim {
	case '{':
		exact := map[string]int{}
		folded := map[string]string{} // lower-cased key -> first spelling seen
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				d.err = err
				return
			}
			key, _ := ktok.(string)
			exact[key]++
			lower := strings.ToLower(key)
			sev := SeverityMedium
			if dupSecurityKeys[lower] {
				sev = SeverityHigh
			}
			switch {
			case exact[key] == 2:
				d.sc.add(Finding{
					RuleID: RuleDuplicateKey, Severity: sev, Confidence: 0.95,
					Surface: "json", Path: path + "." + key,
					Message:  fmt.Sprintf("JSON object repeats key %q; parsers disagree on first-vs-last value, so the guard/client and the peer can act on different %q values (parser differential)", key, key),
					Evidence: path + "." + key,
					Fix:      "Emit each key exactly once; reject messages with duplicate keys instead of picking a winner.",
				})
			case exact[key] == 1 && folded[lower] != "" && folded[lower] != key:
				d.sc.add(Finding{
					RuleID: RuleDuplicateKey, Severity: sev, Confidence: 0.9,
					Surface: "json", Path: path + "." + key,
					Message:  fmt.Sprintf("JSON object carries case-variant keys %q and %q; case-insensitive decoders (Go struct matching) fold them into one field while strict parsers keep both, so peers disagree on the value", folded[lower], key),
					Evidence: path + "." + folded[lower] + " / " + path + "." + key,
					Fix:      "Use one exact spelling per key; reject case-variant duplicates.",
				})
			}
			if folded[lower] == "" {
				folded[lower] = key
			}
			d.value(dec, path+"."+key, depth+1)
			if d.err != nil {
				return
			}
		}
		if _, err := dec.Token(); err != nil { // closing }
			d.err = err
		}
	case '[':
		i := 0
		for dec.More() {
			d.value(dec, fmt.Sprintf("%s[%d]", path, i), depth+1)
			if d.err != nil {
				return
			}
			i++
		}
		if _, err := dec.Token(); err != nil { // closing ]
			d.err = err
		}
	}
}
