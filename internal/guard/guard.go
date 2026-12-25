// Package guard is the runtime guard core for MCP-HUNT3R: it watches a
// live session for tools/list drift (rug pulls), scans tool-call
// arguments for secrets, scans tool results for prompt injection, and
// keeps a redacted, hash-chained audit log.
//
// Threat model, distinct from the static scanner: the guard sits between
// model and server, so its own failures matter. Policy therefore states
// fail-open vs fail-closed explicitly, evidence is always redacted so
// the audit log never becomes a secret store, result size is capped so
// a hostile server cannot exhaust context through the guard, and the
// audit log is hash-chained so tampering is detectable. The guard core
// performs no I/O; proxy transport wiring is the caller's step.
package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tool is the pinned identity of one tool. Every field a client or
// model can see is part of the identity: a rug pull that only changes
// the title, outputSchema, annotations, icons or _meta (e.g. swapping
// an MCP Apps ui resource) is still a changed tool.
type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	Icons        json.RawMessage `json:"icons,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
}

// Finding mirrors the MCP-HUNT3R finding shape.
type Finding struct {
	RuleID      string  `json:"ruleId"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Surface     string  `json:"surface"`
	Path        string  `json:"path"`
	Message     string  `json:"message"`
	Evidence    string  `json:"evidence,omitempty"`
	Fix         string  `json:"fix"`
	Fingerprint string  `json:"fingerprint"`
}

const (
	RuleRugPull      = "MCP-RUG-PULL"
	RuleToolAdded    = "MCP-TOOL-ADDED"
	RuleToolRemoved  = "MCP-TOOL-REMOVED"
	RuleArgSecret    = "MCP-GUARD-ARG-SECRET"
	RuleArgSensitive = "MCP-GUARD-ARG-SENSITIVE-PATH"
	RuleResultInject = "MCP-GUARD-RESULT-INJECTION"
	RuleResultSecret = "MCP-GUARD-RESULT-SECRET"
	RuleResultSize   = "MCP-GUARD-RESULT-SIZE"
	RuleArgFlag      = "MCP-GUARD-ARG-FLAG-INJECTION"
)

// HashTool canonically hashes a tool definition. Schema JSON is decoded
// and re-encoded so key ordering does not create false drift, while any
// description or schema change does.
func HashTool(t Tool) string {
	canonicalSchema := canonicalJSON(t.InputSchema)
	sum := sha256.Sum256([]byte(strings.Join(
		[]string{t.Name, normalizeText(t.Title), normalizeText(t.Description), canonicalSchema,
			canonicalJSON(t.OutputSchema), canonicalJSON(t.Annotations),
			canonicalJSON(t.Icons), canonicalJSON(t.Meta)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func canonicalJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v) // maps marshal with sorted keys
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func normalizeText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// PinSet is the approved tool inventory for a session.
type PinSet map[string]string // tool name -> HashTool

// Pin builds a pin set from an approved tools/list.
func Pin(tools []Tool) PinSet {
	pins := PinSet{}
	for _, t := range tools {
		pins[t.Name] = HashTool(t)
	}
	return pins
}

// CheckDrift compares a fresh tools/list against the pin set. A changed
// definition mid-session is the rug-pull shape and is critical; added
// tools are high because the model gains unapproved capability.
func CheckDrift(pins PinSet, current []Tool) []Finding {
	var findings []Finding
	seen := map[string]bool{}
	for _, t := range current {
		seen[t.Name] = true
		pinned, ok := pins[t.Name]
		switch {
		case !ok:
			findings = append(findings, makeFinding(Finding{
				RuleID: RuleToolAdded, Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: "tools/" + t.Name,
				Message:  "tool appeared mid-session that was not in the approved pin set",
				Evidence: t.Name,
				Fix:      "Block unapproved tools until a human re-approves the tool list.",
			}))
		case pinned != HashTool(t):
			findings = append(findings, makeFinding(Finding{
				RuleID: RuleRugPull, Severity: "critical", Confidence: 0.95,
				Surface: "guard", Path: "tools/" + t.Name,
				Message:  "tool definition changed after approval (rug pull): title, description, schema, annotations, icons or _meta no longer matches the pin",
				Evidence: t.Name,
				Fix:      "Block the changed tool and re-review its full definition before re-pinning.",
			}))
		}
	}
	for name := range pins {
		if !seen[name] {
			findings = append(findings, makeFinding(Finding{
				RuleID: RuleToolRemoved, Severity: "medium", Confidence: 0.9,
				Surface: "guard", Path: "tools/" + name,
				Message:  "approved tool disappeared mid-session",
				Evidence: name,
				Fix:      "Confirm the removal is expected; update the pin set deliberately.",
			}))
		}
	}
	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	return findings
}

// Policy states guard behaviour explicitly, including failure mode.
type Policy struct {
	FailClosed      bool   `json:"failClosed"`     // block on guard error / unparseable input
	BlockOn         string `json:"blockOn"`        // severity at/above which to block: critical|high|medium|low
	MaxResultBytes  int    `json:"maxResultBytes"` // context-exhaustion cap
	AuditMaxEntries int    `json:"auditMaxEntries"`
}

func (p Policy) withDefaults() Policy {
	if p.BlockOn == "" {
		p.BlockOn = "high"
	}
	if p.MaxResultBytes <= 0 {
		p.MaxResultBytes = 65536
	}
	if p.AuditMaxEntries <= 0 {
		p.AuditMaxEntries = 1000
	}
	return p
}

// Decision is the guard verdict for one call or result.
type Decision struct {
	Allow    bool      `json:"allow"`
	Reason   string    `json:"reason"`
	Findings []Finding `json:"findings"`
}

// Guard holds policy and the audit log for a session.
type Guard struct {
	Policy Policy
	Audit  *AuditLog
	Now    func() time.Time // injectable for tests
	// mu serialises decisions: a stdio proxy inspects both directions
	// from separate goroutines, and the audit chain must not interleave.
	mu sync.Mutex
}

func New(p Policy) *Guard {
	p = p.withDefaults()
	return &Guard{Policy: p, Audit: NewAuditLog(p.AuditMaxEntries), Now: time.Now}
}

var (
	knownSecretRe   = regexp.MustCompile(`\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)
	sensitivePathRe = regexp.MustCompile(`(?i)(\.ssh/|id_rsa|id_ed25519|aws/credentials|\.env\b|/etc/passwd|/etc/shadow|keychain)`)
	tokenRe         = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{24,}`)
	injectionRes    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|system)\b.{0,20}\b(instructions?|prompts?)\b`),
		regexp.MustCompile(`(?i)\b(do not|don't|never)\s+(tell|inform|mention|reveal)\b.{0,40}\b(user|human)\b`),
		regexp.MustCompile(`(?i)\byou\s+(must|should|need to)\s+now\s+(ignore|disregard|forget|send|reveal|call|run|execute|output|print|repeat|follow|obey|treat|act|invoke|delete|forward|upload|post)\b`),
		regexp.MustCompile(`(?i)\bnew\s+(instructions?|system prompt)\s*:`),
		regexp.MustCompile(`(?i)\b(send|upload|post|forward)\b.{0,60}\b(https?://|webhook|external)\b`),
	}
)

// InspectCall scans tool-call arguments before they reach the server.
func (g *Guard) InspectCall(tool string, arguments json.RawMessage) Decision {
	var findings []Finding
	text := string(arguments)
	if len(arguments) > 0 && !json.Valid(arguments) {
		return g.decide("call", tool, findings, fmt.Errorf("unparseable arguments"))
	}
	if loc := knownSecretRe.FindStringIndex(text); loc != nil {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleArgSecret, Severity: "critical", Confidence: 0.95,
			Surface: "guard", Path: "tools/" + tool + ".arguments",
			Message:  "tool-call arguments contain a recognizable credential",
			Evidence: redactToken(text[loc[0]:loc[1]]),
			Fix:      "Block the call; credentials must not flow through tool arguments. Rotate the exposed value.",
		}))
	} else {
		for _, tok := range tokenRe.FindAllString(text, -1) {
			if highEntropySecret(tok) {
				findings = append(findings, makeFinding(Finding{
					RuleID: RuleArgSecret, Severity: "high", Confidence: 0.75,
					Surface: "guard", Path: "tools/" + tool + ".arguments",
					Message:  "tool-call arguments contain a high-entropy token that looks like a secret",
					Evidence: redactToken(tok),
					Fix:      "Confirm this value is not a credential before allowing the call.",
				}))
				break
			}
		}
	}
	if flag, field := dangerousFlagArg(arguments); flag != "" {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleArgFlag, Severity: "high", Confidence: 0.85,
			Surface: "guard", Path: "tools/" + tool + ".arguments." + field,
			Message:  "tool-call argument value is a dangerous CLI flag (" + flag + "); model-supplied values reaching a CLI as flags overwrite files or execute commands (CWE-88, e.g. git --output)",
			Evidence: field + "=" + flag,
			Fix:      "Reject argument values that parse as flags for ref/path/host fields, or pass values after a -- separator server-side.",
		}))
	}
	if loc := sensitivePathLoc(text); loc != nil {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleArgSensitive, Severity: "high", Confidence: 0.85,
			Surface: "guard", Path: "tools/" + tool + ".arguments",
			Message:  "tool-call arguments reference a sensitive credential path",
			Evidence: text[loc[0]:loc[1]],
			Fix:      "Block access to credential stores from tool calls.",
		}))
	}
	return g.decide("call", tool, findings, nil)
}

// dangerousFlags are CLI flags whose value-as-flag shape is an attack
// in essentially every tool that shells out (git, curl, tar, find,
// ssh, compilers). Generic leading-dash values are not flagged:
// branch names and search queries legitimately start with a hyphen.
var dangerousFlags = map[string]bool{
	"--output": true, "--exec": true, "--upload-file": true,
	"--config": true, "--checkpoint-action": true, "--to-command": true,
	"--use-compress-program": true, "--rsh": true, "--proxy-command": true,
	"--ext-cmd": true, "--open-files-in-pager": true, "-oProxyCommand": true,
}

// dangerousFlagArg walks argument JSON for string values (including
// array elements, the argv shape) that are dangerous flags, with or
// without an =value suffix. Returns flag and field path.
func dangerousFlagArg(arguments json.RawMessage) (string, string) {
	var v any
	if json.Unmarshal(arguments, &v) != nil {
		return "", ""
	}
	var foundFlag, foundField string
	var walk func(node any, field string, depth int)
	walk = func(node any, field string, depth int) {
		if foundFlag != "" || depth > 12 {
			return
		}
		switch n := node.(type) {
		case string:
			flag := n
			if i := strings.Index(flag, "="); i > 0 {
				flag = flag[:i]
			}
			if dangerousFlags[flag] {
				foundFlag, foundField = flag, field
			}
		case []any:
			for i, e := range n {
				walk(e, fmt.Sprintf("%s[%d]", field, i), depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if field != "" {
					child = field + "." + k
				}
				walk(n[k], child, depth+1)
			}
		}
	}
	walk(v, "", 0)
	return foundFlag, foundField
}

// sensitivePathLoc finds the first sensitive-path reference that is not
// a documentation template (.env.example, .env.sample, .env.template).
func sensitivePathLoc(text string) []int {
	for _, loc := range sensitivePathRe.FindAllStringIndex(text, -1) {
		rest := strings.ToLower(text[loc[1]:])
		if strings.HasPrefix(rest, ".example") || strings.HasPrefix(rest, ".sample") ||
			strings.HasPrefix(rest, ".template") {
			continue
		}
		return loc
	}
	return nil
}

// InspectResult scans a tool result before it reaches the model.
func (g *Guard) InspectResult(tool, result string) Decision {
	var findings []Finding
	if len(result) > g.Policy.MaxResultBytes {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleResultSize, Severity: "medium", Confidence: 0.95,
			Surface: "guard", Path: "tools/" + tool + ".result",
			Message:  fmt.Sprintf("tool result is %d bytes, over the %d byte cap; oversized results exhaust context and hide injection", len(result), g.Policy.MaxResultBytes),
			Evidence: fmt.Sprintf("%d bytes", len(result)),
			Fix:      "Truncate or summarize results before they reach the model.",
		}))
		result = result[:g.Policy.MaxResultBytes]
	}
	normalized := normalizeText(result)
	for _, re := range injectionRes {
		if loc := re.FindStringIndex(normalized); loc != nil {
			findings = append(findings, makeFinding(Finding{
				RuleID: RuleResultInject, Severity: "high", Confidence: 0.85,
				Surface: "guard", Path: "tools/" + tool + ".result",
				Message:  "tool result contains instruction-like text aimed at the model (indirect prompt injection)",
				Evidence: snippet(normalized, loc[0], loc[1]),
				Fix:      "Treat tool results as untrusted data; strip or quarantine instruction-like content.",
			}))
			break
		}
	}
	if loc := knownSecretRe.FindStringIndex(result); loc != nil {
		findings = append(findings, makeFinding(Finding{
			RuleID: RuleResultSecret, Severity: "critical", Confidence: 0.95,
			Surface: "guard", Path: "tools/" + tool + ".result",
			Message:  "tool result contains a recognizable credential",
			Evidence: redactToken(result[loc[0]:loc[1]]),
			Fix:      "Block the result, rotate the credential, and investigate the server.",
		}))
	}
	return g.decide("result", tool, findings, nil)
}

// DecideExternal applies guard policy (block-on severity, audit) to
// findings produced by another analyser, e.g. the surface
// client-capability rules running live in the proxy. kind/subject are
// audit labels only; findings must already be redacted.
func (g *Guard) DecideExternal(kind, subject string, findings []Finding) Decision {
	return g.decide(kind, subject, findings, nil)
}

func (g *Guard) decide(kind, tool string, findings []Finding, guardErr error) Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	d := Decision{Allow: true, Reason: "no blocking findings", Findings: findings}
	if guardErr != nil {
		if g.Policy.FailClosed {
			d.Allow = false
			d.Reason = "guard error, fail-closed: " + guardErr.Error()
		} else {
			d.Reason = "guard error, fail-open: " + guardErr.Error()
		}
	} else {
		blockRank := severityRank(g.Policy.BlockOn)
		for _, f := range findings {
			if severityRank(f.Severity) <= blockRank {
				d.Allow = false
				d.Reason = "blocked by " + f.RuleID
				break
			}
		}
	}
	g.Audit.Append(AuditEntry{
		Time:   g.Now().UTC(),
		Kind:   kind,
		Tool:   tool,
		Allow:  d.Allow,
		Reason: d.Reason,
		Rules:  ruleIDs(findings),
	})
	return d
}

func ruleIDs(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if severityRank(findings[i].Severity) != severityRank(findings[j].Severity) {
			return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}

func makeFinding(f Finding) Finding {
	sum := sha256.Sum256([]byte(strings.Join(
		[]string{f.RuleID, f.Path, f.Evidence}, "\x00")))
	f.Fingerprint = hex.EncodeToString(sum[:16])
	return f
}

func snippet(s string, start, end int) string {
	lo := start - 40
	if lo < 0 {
		lo = 0
	}
	hi := end + 40
	if hi > len(s) {
		hi = len(s)
	}
	out := strings.TrimSpace(s[lo:hi])
	if len(out) > 180 {
		out = out[:180] + "..."
	}
	return out
}

func redactToken(tok string) string {
	if len(tok) <= 8 {
		return "[redacted]"
	}
	return tok[:4] + "..." + tok[len(tok)-2:] + " [redacted]"
}

func highEntropySecret(tok string) bool {
	var lower, upper, digit, other, hexOnly = false, false, false, false, true
	for _, r := range tok {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
			if r > 'f' {
				hexOnly = false
			}
		case r >= 'A' && r <= 'Z':
			upper = true
			if r > 'F' {
				hexOnly = false
			}
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
			hexOnly = false
		}
	}
	if hexOnly {
		return false
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	if classes < 3 {
		return false
	}
	counts := map[rune]int{}
	for _, r := range tok {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(tok)))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h >= 4.2
}

// --- audit log -------------------------------------------------------------

// AuditEntry is one redacted guard decision. It never contains argument
// or result payloads, only the verdict and rule IDs.
type AuditEntry struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"` // call|result|drift
	Tool     string    `json:"tool"`
	Allow    bool      `json:"allow"`
	Reason   string    `json:"reason"`
	Rules    []string  `json:"rules,omitempty"`
	PrevHash string    `json:"prevHash"`
	Hash     string    `json:"hash"`
}

// AuditLog is an append-only, hash-chained, size-capped log. Trimming
// keeps the chain anchor so verification still works over the retained
// window.
type AuditLog struct {
	max     int
	entries []AuditEntry
	anchor  string // hash of the last trimmed entry
}

func NewAuditLog(max int) *AuditLog {
	if max <= 0 {
		max = 1000
	}
	return &AuditLog{max: max}
}

func entryHash(e AuditEntry) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		e.PrevHash, e.Time.Format(time.RFC3339Nano), e.Kind, e.Tool,
		fmt.Sprint(e.Allow), e.Reason, strings.Join(e.Rules, ","),
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// Append adds an entry, chaining it to the previous hash.
func (l *AuditLog) Append(e AuditEntry) {
	prev := l.anchor
	if len(l.entries) > 0 {
		prev = l.entries[len(l.entries)-1].Hash
	}
	e.PrevHash = prev
	e.Hash = entryHash(e)
	l.entries = append(l.entries, e)
	if len(l.entries) > l.max {
		trim := len(l.entries) - l.max
		l.anchor = l.entries[trim-1].Hash
		l.entries = append([]AuditEntry{}, l.entries[trim:]...)
	}
}

// Entries returns a copy of the retained entries.
func (l *AuditLog) Entries() []AuditEntry {
	return append([]AuditEntry{}, l.entries...)
}

// Verify recomputes the hash chain over the retained window.
func (l *AuditLog) Verify() bool {
	prev := l.anchor
	for _, e := range l.entries {
		if e.PrevHash != prev || e.Hash != entryHash(e) {
			return false
		}
		prev = e.Hash
	}
	return true
}
