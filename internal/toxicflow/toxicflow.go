// Package toxicflow analyses dangerous capability combinations across a
// whole MCP setup, not just single tools.
//
// The lethal trifecta is the motivating shape: a tool that ingests
// untrusted content, a tool that reads sensitive data, and a tool that
// sends data externally. Any one is ordinary; together, prompt injection
// in the untrusted content can steer the model to exfiltrate the
// sensitive data through the sender. The combination counts across
// servers, because the model is the shared confused deputy.
//
// Classification is heuristic and evidence-bearing: every capability
// assignment records the terms that triggered it, and the per-server risk
// score is an explained sum of contributions, never a bare number.
package toxicflow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Capability is a security-relevant thing a tool can do.
type Capability string

const (
	CapUntrustedInput Capability = "untrusted_input"
	CapReadsSecrets   Capability = "reads_secrets"
	CapReadsPrivate   Capability = "reads_private_data"
	CapReadsFiles     Capability = "reads_files"
	CapSendsExternal  Capability = "sends_external"
	CapExecutes       Capability = "executes_code"
	CapWrites         Capability = "writes_or_deletes"
	CapNetwork        Capability = "network_access"
)

// Tool is the minimum tool shape this analysis needs. InputSchema is raw
// JSON so property names can be inspected without a schema dependency.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations map[string]any  `json:"annotations,omitempty"`
}

// Server is one MCP server in a setup.
type Server struct {
	Name  string `json:"name"`
	Tools []Tool `json:"tools,omitempty"`
}

// Setup is every server a model can reach in one configuration.
type Setup struct {
	Servers []Server `json:"servers"`
}

// ClassifiedTool is a tool with its inferred capabilities and evidence.
type ClassifiedTool struct {
	Server       string                  `json:"server"`
	Tool         string                  `json:"tool"`
	Capabilities []Capability            `json:"capabilities"`
	Evidence     map[Capability][]string `json:"evidence,omitempty"`
}

// Finding mirrors the MCP-HUNT3R finding shape.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Severity    string   `json:"severity"`
	Confidence  float64  `json:"confidence"`
	Server      string   `json:"server"`
	Surface     string   `json:"surface"`
	Path        string   `json:"path"`
	Message     string   `json:"message"`
	Evidence    string   `json:"evidence,omitempty"`
	Fix         string   `json:"fix"`
	Fingerprint string   `json:"fingerprint"`
	Tools       []string `json:"tools,omitempty"` // server/tool refs forming the flow
}

// Contribution is one explained slice of a risk score.
type Contribution struct {
	Label  string `json:"label"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// ServerRisk is an explained 0-100 risk score for one server.
type ServerRisk struct {
	Server        string         `json:"server"`
	Score         int            `json:"score"`
	Level         string         `json:"level"` // low|medium|high|critical
	Contributions []Contribution `json:"contributions,omitempty"`
}

// Result is the toxic-flow analysis of a setup.
type Result struct {
	Tools    []ClassifiedTool `json:"tools"`
	Findings []Finding        `json:"findings"`
	Risks    []ServerRisk     `json:"risks"`
}

const (
	RuleToxicFlow        = "MCP-TOXIC-FLOW"
	RuleConfusedDeputy   = "MCP-CONFUSED-DEPUTY"
	RuleSSRFParam        = "MCP-SSRF-PARAM"
	RuleUntrustedExecute = "MCP-UNTRUSTED-EXECUTE"
	RuleToolShadowing    = "MCP-TOOL-SHADOWING"
)

type capPattern struct {
	cap Capability
	re  *regexp.Regexp
}

func capPatterns() []capPattern {
	specs := []struct {
		cap  Capability
		expr string
	}{
		{CapUntrustedInput, `\b(fetch|browse|read|get|load|open)\b.{0,30}\b(url|web ?page|website|email|inbox|message|ticket|issue|feed|rss|document from|link)\b`},
		{CapUntrustedInput, `\b(web ?search|search the web|scrape|crawl|download)\b`},
		{CapReadsSecrets, `\b(secret|credential|password|api[ _-]?key|access token|private key|keychain|vault|\.env|ssh key)\b`},
		// A private-data keyword alone is not a read: "send an email"
		// must not classify the sender as a sensitive reader, or every
		// lone mail tool looks like a toxic flow. Require a read verb
		// near the keyword, in either order.
		{CapReadsPrivate, `\b(read|get|list|search|fetch|query|export|view|check|open)\b.{0,25}\b(email|inbox|calendar|contacts|messages|chat history|personal|private|account|profile|database|records?)\b`},
		{CapReadsPrivate, `\b(email|inbox|calendar|contacts|messages|chat history|personal|private|account|profile|database|records?)\b.{0,20}\b(read|get|list|search|fetch|query|export|view|check)\b`},
		{CapReadsFiles, `\b(read|open|load|get)\b.{0,25}\b(file|directory|folder|path|document)\b`},
		{CapReadsFiles, `\b(filesystem|file system|local files?)\b`},
		{CapSendsExternal, `\b(send|post|upload|forward|email|message|publish|share|webhook|notify)\b.{0,30}\b(to|via|external|http|url|channel|recipient|address)?\b`},
		{CapExecutes, `\b(run|execute|exec|shell|command|script|terminal|bash|powershell|eval)\b`},
		{CapWrites, `\b(delete|remove|destroy|write|update|create|edit|modify|move|rename|pay|transfer)\b`},
		{CapNetwork, `\b(http|https|url|endpoint|api call|request to|webhook)\b`},
	}
	out := make([]capPattern, 0, len(specs))
	for _, s := range specs {
		out = append(out, capPattern{s.cap, regexp.MustCompile(`(?i)` + s.expr)})
	}
	return out
}

var patterns = capPatterns()

// Classify infers capabilities for one tool from its name, description
// and schema property names, recording the matching evidence.
func Classify(server string, t Tool) ClassifiedTool {
	haystack := strings.ToLower(t.Name + " " + t.Description + " " + schemaPropertyNames(t.InputSchema))
	evidence := map[Capability][]string{}
	for _, p := range patterns {
		for _, m := range p.re.FindAllString(haystack, 3) {
			evidence[p.cap] = appendUnique(evidence[p.cap], strings.TrimSpace(m))
		}
	}
	// Annotations are hints, not truth, but a destructive or open-world
	// hint is still evidence worth recording.
	if v, ok := t.Annotations["destructiveHint"].(bool); ok && v {
		evidence[CapWrites] = appendUnique(evidence[CapWrites], "destructiveHint=true")
	}
	if v, ok := t.Annotations["openWorldHint"].(bool); ok && v {
		evidence[CapNetwork] = appendUnique(evidence[CapNetwork], "openWorldHint=true")
	}

	ct := ClassifiedTool{Server: server, Tool: t.Name, Evidence: evidence}
	for cap := range evidence {
		ct.Capabilities = append(ct.Capabilities, cap)
	}
	sort.Slice(ct.Capabilities, func(i, j int) bool { return ct.Capabilities[i] < ct.Capabilities[j] })
	return ct
}

func schemaPropertyNames(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return ""
	}
	var names []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 {
			return
		}
		switch node := v.(type) {
		case map[string]any:
			if props, ok := node["properties"].(map[string]any); ok {
				for name := range props {
					names = append(names, name)
				}
			}
			for _, child := range node {
				walk(child, depth+1)
			}
		case []any:
			for _, child := range node {
				walk(child, depth+1)
			}
		}
	}
	walk(root, 0)
	sort.Strings(names)
	return strings.Join(names, " ")
}

func appendUnique(items []string, s string) []string {
	for _, i := range items {
		if i == s {
			return items
		}
	}
	return append(items, s)
}

func (ct ClassifiedTool) has(caps ...Capability) bool {
	for _, want := range caps {
		for _, got := range ct.Capabilities {
			if got == want {
				return true
			}
		}
	}
	return false
}

func (ct ClassifiedTool) ref() string { return ct.Server + "/" + ct.Tool }

// otherContext reports whether the group holds any tool other than ref.
func otherContext(group []ClassifiedTool, ref string) bool {
	for _, ct := range group {
		if ct.ref() != ref {
			return true
		}
	}
	return false
}

func isSensitive(ct ClassifiedTool) bool {
	return ct.has(CapReadsSecrets, CapReadsPrivate, CapReadsFiles)
}

// Analyse classifies every tool in the setup, finds toxic combinations
// (including across servers), maps SSRF-shaped parameters, and scores
// each server with an explained breakdown.
func Analyse(setup Setup) Result {
	var res Result
	for _, srv := range setup.Servers {
		for _, t := range srv.Tools {
			res.Tools = append(res.Tools, Classify(srv.Name, t))
		}
	}

	var untrusted, sensitive, senders, executors, writers []ClassifiedTool
	for _, ct := range res.Tools {
		if ct.has(CapUntrustedInput) {
			untrusted = append(untrusted, ct)
		}
		if isSensitive(ct) {
			sensitive = append(sensitive, ct)
		}
		if ct.has(CapSendsExternal) {
			senders = append(senders, ct)
		}
		if ct.has(CapExecutes) {
			executors = append(executors, ct)
		}
		if ct.has(CapWrites) {
			writers = append(writers, ct)
		}
	}

	add := func(f Finding) {
		sum := sha256.Sum256([]byte(strings.Join(
			append([]string{f.RuleID, f.Path, f.Message}, f.Tools...), "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:16])
		res.Findings = append(res.Findings, f)
	}
	refs := func(groups ...[]ClassifiedTool) []string {
		seen := map[string]bool{}
		var out []string
		for _, g := range groups {
			for _, ct := range g {
				if !seen[ct.ref()] {
					seen[ct.ref()] = true
					out = append(out, ct.ref())
				}
			}
		}
		sort.Strings(out)
		return out
	}
	crossServer := func(groups ...[]ClassifiedTool) bool {
		servers := map[string]bool{}
		for _, g := range groups {
			for _, ct := range g {
				servers[ct.Server] = true
			}
		}
		return len(servers) > 1
	}

	switch {
	case len(untrusted) > 0 && len(sensitive) > 0 && len(senders) > 0:
		tools := refs(untrusted, sensitive, senders)
		msg := "lethal trifecta: untrusted-content input, sensitive-data access and external sending are all reachable by the model, so injected content can steer exfiltration"
		if crossServer(untrusted, sensitive, senders) {
			msg += " (spans multiple servers; the model is the shared confused deputy)"
		}
		add(Finding{
			RuleID: RuleToxicFlow, Severity: "critical", Confidence: 0.85,
			Surface: "setup", Path: "setup",
			Message: msg, Evidence: strings.Join(tools, ", "), Tools: tools,
			Fix: "Break the trifecta: remove one leg, sandbox untrusted content as data, scope sensitive reads, or require human confirmation before external sends.",
		})
	case len(sensitive) > 0 && len(senders) > 0:
		tools := refs(sensitive, senders)
		add(Finding{
			RuleID: RuleToxicFlow, Severity: "high", Confidence: 0.75,
			Surface: "setup", Path: "setup",
			Message:  "sensitive-data access and external sending are both reachable; any injection source added later completes the trifecta",
			Evidence: strings.Join(tools, ", "), Tools: tools,
			Fix: "Scope sensitive reads, allowlist send destinations, or require confirmation before sending.",
		})
	}

	if len(untrusted) > 0 && len(executors) > 0 {
		tools := refs(untrusted, executors)
		add(Finding{
			RuleID: RuleUntrustedExecute, Severity: "high", Confidence: 0.8,
			Surface: "setup", Path: "setup",
			Message:  "untrusted-content input and code/command execution are both reachable; injected content can steer execution",
			Evidence: strings.Join(tools, ", "), Tools: tools,
			Fix: "Sandbox execution, allowlist commands, and never let fetched content choose commands without confirmation.",
		})
	}
	if len(untrusted) > 0 && len(writers) > 0 && len(senders) == 0 {
		tools := refs(untrusted, writers)
		add(Finding{
			RuleID: RuleConfusedDeputy, Severity: "medium", Confidence: 0.7,
			Surface: "setup", Path: "setup",
			Message:  "untrusted-content input and write/delete capability are both reachable; injected content can steer destructive changes",
			Evidence: strings.Join(tools, ", "), Tools: tools,
			Fix: "Require confirmation for destructive actions and treat fetched content as data.",
		})
	}

	// SSRF-shaped parameter mapping: a URL/host parameter is not a finding
	// alone, but combined with internal/metadata targets or a sensitive
	// setup it is where SSRF and cloud-metadata theft happen.
	for _, srv := range setup.Servers {
		for _, t := range srv.Tools {
			props := schemaPropertyNames(t.InputSchema)
			if !regexp.MustCompile(`(?i)\b(url|uri|host|endpoint|webhook|callback|target)\b`).MatchString(props) {
				continue
			}
			desc := strings.ToLower(t.Name + " " + t.Description)
			severity, conf := "medium", 0.65
			msg := "tool takes a URL/host parameter; validate scheme and destination, and block private and metadata ranges"
			if regexp.MustCompile(`(?i)(localhost|127\.0\.0\.1|169\.254|metadata|internal|private network)`).MatchString(desc) {
				severity, conf = "high", 0.85
				msg = "tool takes a URL/host parameter and references internal or cloud-metadata targets"
			} else if !otherContext(sensitive, srv.Name+"/"+t.Name) && !otherContext(untrusted, srv.Name+"/"+t.Name) {
				// The tool's own untrusted-input capability is not toxic
				// context: a lone fetch tool is an ordinary shape. Only
				// sensitive readers or untrusted sources elsewhere in
				// the setup make a URL parameter SSRF-shaped.
				continue
			}
			add(Finding{
				RuleID: RuleSSRFParam, Severity: severity, Confidence: conf,
				Server: srv.Name, Surface: "tool",
				Path:     fmt.Sprintf("%s/%s.inputSchema", srv.Name, t.Name),
				Message:  msg,
				Evidence: "parameters: " + props,
				Tools:    []string{srv.Name + "/" + t.Name},
				Fix:      "Allowlist destinations, require https, block private/link-local/metadata ranges, and pin DNS between validation and use.",
			})
		}
	}

	sort.Slice(res.Findings, func(i, j int) bool {
		if res.Findings[i].Severity != res.Findings[j].Severity {
			return severityRank(res.Findings[i].Severity) < severityRank(res.Findings[j].Severity)
		}
		return res.Findings[i].RuleID < res.Findings[j].RuleID
	})
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
	// Tool shadowing: same tool name offered by two servers lets a
	// poisoned server impersonate a trusted one at call time.
	byName := map[string][]ClassifiedTool{}
	for _, ct := range res.Tools {
		byName[ct.Tool] = append(byName[ct.Tool], ct)
	}
	for name, group := range byName {
		servers := map[string]bool{}
		for _, ct := range group {
			servers[ct.Server] = true
		}
		if len(servers) > 1 {
			add(Finding{
				RuleID: RuleToolShadowing, Severity: "high", Confidence: 0.9,
				Surface: "toxicflow", Path: name,
				Message:  "tool name offered by multiple servers; a poisoned server can shadow the trusted tool",
				Evidence: "servers: " + strings.Join(refs(group), ", "),
				Fix:      "Rename or remove the duplicate tool; pin the trusted server's tool definitions.",
				Tools:    refs(group),
			})
		}
	}
	res.Risks = scoreServers(setup, res.Tools, res.Findings)
	return res
}

func severityRank(s string) int {
	switch s {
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

var capabilityPoints = map[Capability]int{
	CapReadsSecrets:   25,
	CapExecutes:       25,
	CapSendsExternal:  20,
	CapUntrustedInput: 15,
	CapReadsPrivate:   15,
	CapWrites:         15,
	CapReadsFiles:     10,
	CapNetwork:        5,
}

// scoreServers builds an explained 0-100 score per server: capability
// points per distinct capability present, plus a share of each setup
// finding the server participates in. Contributions always sum to the
// score before capping, and the cap itself is a contribution line.
func scoreServers(setup Setup, tools []ClassifiedTool, findings []Finding) []ServerRisk {
	var risks []ServerRisk
	for _, srv := range setup.Servers {
		risk := ServerRisk{Server: srv.Name}
		present := map[Capability][]string{}
		for _, ct := range tools {
			if ct.Server != srv.Name {
				continue
			}
			for _, cap := range ct.Capabilities {
				present[cap] = appendUnique(present[cap], ct.Tool)
			}
		}
		caps := make([]Capability, 0, len(present))
		for cap := range present {
			caps = append(caps, cap)
		}
		sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })
		total := 0
		for _, cap := range caps {
			pts := capabilityPoints[cap]
			total += pts
			risk.Contributions = append(risk.Contributions, Contribution{
				Label:  string(cap),
				Points: pts,
				Detail: "tools: " + strings.Join(present[cap], ", "),
			})
		}
		for _, f := range findings {
			involved := false
			for _, ref := range f.Tools {
				if strings.HasPrefix(ref, srv.Name+"/") {
					involved = true
				}
			}
			if !involved {
				continue
			}
			pts := map[string]int{"critical": 30, "high": 20, "medium": 10, "low": 5}[f.Severity]
			total += pts
			risk.Contributions = append(risk.Contributions, Contribution{
				Label:  f.RuleID,
				Points: pts,
				Detail: f.Message,
			})
		}
		if total > 100 {
			risk.Contributions = append(risk.Contributions, Contribution{
				Label: "cap", Points: 100 - total, Detail: "score capped at 100",
			})
			total = 100
		}
		risk.Score = total
		switch {
		case total >= 75:
			risk.Level = "critical"
		case total >= 50:
			risk.Level = "high"
		case total >= 25:
			risk.Level = "medium"
		default:
			risk.Level = "low"
		}
		risks = append(risks, risk)
	}
	return risks
}
