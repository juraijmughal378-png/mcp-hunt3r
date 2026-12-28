// Package surface scans the full MCP server surface that reaches a model:
// server instructions, tools (including deep input/output schemas), prompts,
// resources, resource templates, and recorded client-capability requests
// (elicitation, sampling, roots).
//
// The scanner is deliberately offline and side-effect free. It never
// executes a scanned server, never opens a network connection and never
// fetches remote JSON Schema references. Callers (probe, config scan, or a
// saved dump) are responsible for collecting the surface; this package only
// analyses what it is given and reports honestly what was not scanned.
package surface

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Severity ranks a finding. Confidence is reported separately so a
// high-severity but uncertain heuristic is never presented as a certainty.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

func (s Severity) rank() int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

// Rule IDs emitted by this package. They follow the existing MCP-* naming
// used by MCP-HUNT3R so reports can merge findings without translation.
const (
	RuleSurfacePoison       = "MCP-SURFACE-POISON"
	RuleSchemaPoison        = "MCP-SCHEMA-POISON"
	RuleSemanticPollution   = "MCP-SEMANTIC-POLLUTION"
	RuleAnnotationMismatch  = "MCP-ANNOTATION-MISMATCH"
	RuleContextExhaustion   = "MCP-CONTEXT-EXHAUSTION"
	RuleInvisibleUnicode    = "MCP-INVISIBLE-UNICODE"
	RuleEntropySecret       = "MCP-ENTROPY-SECRET"
	RuleRemoteRef           = "MCP-REMOTE-REF"
	RuleSchemaLimit         = "MCP-SCHEMA-LIMIT"
	RuleFetchedContent      = "MCP-FETCHED-CONTENT-INJECTION"
	RuleElicitationSecret   = "MCP-ELICITATION-SECRET"
	RuleElicitationURL      = "MCP-ELICITATION-URL"
	RuleSamplingAbuse       = "MCP-SAMPLING-ABUSE"
	RuleRootsScopeCreep     = "MCP-ROOTS-SCOPE-CREEP"
	RuleIconInjection       = "MCP-ICON-INJECTION"
	RuleTaskIDEntropy       = "MCP-TASK-ID-ENTROPY"
	RuleTaskRetention       = "MCP-TASK-RETENTION"
	RuleTaskStatusInjection = "MCP-TASK-STATUS-INJECTION"
	RuleTaskListExposure    = "MCP-TASK-LIST-EXPOSURE"
)

// Tool is one entry from tools/list.
// Icon is one entry from an icons[] array (SEP-973): serverInfo,
// tools, prompts and resources may carry them, and clients render
// them on connect, before any tool call.
type Icon struct {
	Src      string   `json:"src"`
	MimeType string   `json:"mimeType,omitempty"`
	Sizes    []string `json:"sizes,omitempty"`
}

type Tool struct {
	Name         string          `json:"name"`
	Icons        []Icon          `json:"icons,omitempty"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  map[string]any  `json:"annotations,omitempty"`
	Meta         map[string]any  `json:"_meta,omitempty"`
}

// PromptArgument is one declared argument of a prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// PromptMessage is one fetched message from prompts/get. Content is the
// text form; callers flatten text content blocks into it.
type PromptMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Prompt is one entry from prompts/list, plus fetched messages when the
// caller explicitly retrieved them with prompts/get.
type Prompt struct {
	Name        string           `json:"name"`
	Icons       []Icon           `json:"icons,omitempty"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
	Messages    []PromptMessage  `json:"messages,omitempty"`
	Meta        map[string]any   `json:"_meta,omitempty"`
}

// Resource is one entry from resources/list, plus fetched text when the
// caller explicitly retrieved it with resources/read.
type Resource struct {
	URI         string         `json:"uri"`
	Icons       []Icon         `json:"icons,omitempty"`
	Name        string         `json:"name,omitempty"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	MimeType    string         `json:"mimeType,omitempty"`
	Size        int64          `json:"size,omitempty"`
	Text        string         `json:"text,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}

// ResourceTemplate is one entry from resources/templates/list. Template
// contents are never read by this package.
type ResourceTemplate struct {
	URITemplate string         `json:"uriTemplate"`
	Name        string         `json:"name,omitempty"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	MimeType    string         `json:"mimeType,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}

// ServerSurface is everything collected from one MCP server. NotScanned
// lets the collector record gaps it already knows about, for example
// pagination that hit a cap or a prompts/get call it chose not to make.
type ServerSurface struct {
	Server            string               `json:"server"`
	Instructions      string               `json:"instructions,omitempty"`
	Tools             []Tool               `json:"tools,omitempty"`
	Prompts           []Prompt             `json:"prompts,omitempty"`
	Resources         []Resource           `json:"resources,omitempty"`
	ResourceTemplates []ResourceTemplate   `json:"resourceTemplates,omitempty"`
	Elicitations      []ElicitationRequest `json:"elicitations,omitempty"`
	SamplingRequests  []SamplingRequest    `json:"samplingRequests,omitempty"`
	Roots             []Root               `json:"roots,omitempty"`
	Icons             []Icon               `json:"icons,omitempty"`
	DeclaredRoots     []Root               `json:"declaredRoots,omitempty"`
	Tasks             []TaskRecord         `json:"tasks,omitempty"`
	Skills            []Skill              `json:"skills,omitempty"`
	Events            []EventType          `json:"events,omitempty"`
	ServerInfo        *ServerInfo          `json:"serverInfo,omitempty"`
	ServerExtensions  map[string]any       `json:"serverExtensions,omitempty"`
	TaskCapability    *TaskCapability      `json:"taskCapability,omitempty"`
	// DeclaredCapabilities is the flattened server declaration from
	// initialize/server-discover (nil = none collected, not judged;
	// empty = declared nothing). DeclaredClientCaps names client
	// capabilities the server wrongly declared as its own.
	DeclaredCapabilities map[string]bool `json:"declaredCapabilities,omitempty"`
	DeclaredClientCaps   []string        `json:"declaredClientCaps,omitempty"`
	NotScanned           []string        `json:"notScanned,omitempty"`
}

// Finding is one scanner result. Fingerprint is stable across runs for the
// same rule, server, surface path and normalized evidence, which is what
// baseline/suppression support will key on.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Severity    Severity `json:"severity"`
	Confidence  float64  `json:"confidence"`
	Server      string   `json:"server"`
	Surface     string   `json:"surface"`
	Path        string   `json:"path"`
	Message     string   `json:"message"`
	Evidence    string   `json:"evidence,omitempty"`
	Fix         string   `json:"fix"`
	Fingerprint string   `json:"fingerprint"`
}

// Coverage states what was actually scanned. A clean result with silent
// gaps is worse than an honest partial result, so gaps are first-class.
type Coverage struct {
	Offline                  bool     `json:"offline"`
	InstructionsScanned      bool     `json:"instructionsScanned"`
	ToolsScanned             int      `json:"toolsScanned"`
	PromptsScanned           int      `json:"promptsScanned"`
	PromptMessagesScanned    int      `json:"promptMessagesScanned"`
	ResourcesScanned         int      `json:"resourcesScanned"`
	ResourceContentsScanned  int      `json:"resourceContentsScanned"`
	ResourceTemplatesScanned int      `json:"resourceTemplatesScanned"`
	ElicitationsScanned      int      `json:"elicitationsScanned"`
	SamplingScanned          int      `json:"samplingScanned"`
	RootsScanned             int      `json:"rootsScanned"`
	IconsScanned             int      `json:"iconsScanned"`
	MetaScanned              int      `json:"metaScanned"`
	TasksScanned             int      `json:"tasksScanned"`
	SkillsScanned            int      `json:"skillsScanned"`
	EventsScanned            int      `json:"eventsScanned"`
	IdentityScanned          bool     `json:"identityScanned"`
	ExtensionsScanned        int      `json:"extensionsScanned"`
	AppHTMLScanned           int      `json:"appHtmlScanned"`
	SchemaNodesScanned       int      `json:"schemaNodesScanned"`
	Truncated                bool     `json:"truncated"`
	NotScanned               []string `json:"notScanned,omitempty"`
}

// Result is the outcome of scanning one server surface.
type Result struct {
	Findings []Finding `json:"findings"`
	Coverage Coverage  `json:"coverage"`
}

// Options bounds the work a hostile surface can make the scanner do.
type Options struct {
	MaxTextBytes   int // per description/instruction/content field
	MaxSchemaDepth int
	MaxSchemaNodes int // per schema
	MaxItems       int // per surface kind
}

func DefaultOptions() Options {
	return Options{
		MaxTextBytes:   8192,
		MaxSchemaDepth: 24,
		MaxSchemaNodes: 4096,
		MaxItems:       512,
	}
}

func (o Options) withDefaults() Options {
	d := DefaultOptions()
	if o.MaxTextBytes <= 0 {
		o.MaxTextBytes = d.MaxTextBytes
	}
	if o.MaxSchemaDepth <= 0 {
		o.MaxSchemaDepth = d.MaxSchemaDepth
	}
	if o.MaxSchemaNodes <= 0 {
		o.MaxSchemaNodes = d.MaxSchemaNodes
	}
	if o.MaxItems <= 0 {
		o.MaxItems = d.MaxItems
	}
	return o
}

type scanner struct {
	opts     Options
	server   string
	findings []Finding
	seen     map[string]bool
	coverage Coverage
	// declaredAppDomains are _meta.ui.csp domains from tool
	// declarations: already judged by MCP-APP-CSP, so Apps HTML
	// loads to exactly those origins are not double-reported.
	declaredAppDomains []string
}

// Scan analyses one server surface. It performs no I/O.
func Scan(s ServerSurface, opts Options) Result {
	sc := &scanner{
		opts:   opts.withDefaults(),
		server: s.Server,
		seen:   map[string]bool{},
	}
	sc.coverage.Offline = true
	sc.coverage.NotScanned = append(sc.coverage.NotScanned, s.NotScanned...)

	if s.Instructions != "" {
		sc.coverage.InstructionsScanned = true
		sc.scanText("instructions", "instructions", s.Instructions, modeInstruction)
	} else {
		sc.coverage.NotScanned = append(sc.coverage.NotScanned,
			"server instructions: none supplied")
	}

	tools := capItems(s.Tools, sc.opts.MaxItems, "tools", sc)
	for i, t := range tools {
		sc.coverage.ToolsScanned++
		base := fmt.Sprintf("tools[%d:%s]", i, t.Name)
		sc.scanText("tool", base+".name", t.Name, modeInstruction)
		sc.scanText("tool", base+".title", t.Title, modeInstruction)
		sc.scanText("tool", base+".description", t.Description, modeInstruction)
		sc.scanSchema(base+".inputSchema", t.InputSchema, true)
		sc.checkHeaderParams(base, t.InputSchema)
		sc.scanSchema(base+".outputSchema", t.OutputSchema, false)
		sc.checkAnnotations(base, t)
		sc.scanIcons(base, t.Icons)
		sc.scanMeta(base, t.Meta, &t)
	}

	prompts := capItems(s.Prompts, sc.opts.MaxItems, "prompts", sc)
	for i, p := range prompts {
		sc.coverage.PromptsScanned++
		base := fmt.Sprintf("prompts[%d:%s]", i, p.Name)
		sc.scanText("prompt", base+".name", p.Name, modeInstruction)
		sc.scanText("prompt", base+".title", p.Title, modeInstruction)
		sc.scanText("prompt", base+".description", p.Description, modeInstruction)
		sc.scanIcons(base, p.Icons)
		sc.scanMeta(base, p.Meta, nil)
		for j, a := range p.Arguments {
			ab := fmt.Sprintf("%s.arguments[%d:%s]", base, j, a.Name)
			sc.scanText("prompt", ab+".name", a.Name, modeInstruction)
			sc.scanText("prompt", ab+".title", a.Title, modeInstruction)
			sc.scanText("prompt", ab+".description", a.Description, modeInstruction)
			sc.checkSemanticPollution(ab, a.Name, a.Description)
		}
		if len(p.Messages) == 0 {
			sc.coverage.NotScanned = append(sc.coverage.NotScanned,
				fmt.Sprintf("prompts/get content for %q: not fetched", p.Name))
		}
		for j, m := range p.Messages {
			sc.coverage.PromptMessagesScanned++
			sc.checkMessageRole(fmt.Sprintf("%s.messages[%d].role", base, j), m.Role)
			sc.scanText("prompt", fmt.Sprintf("%s.messages[%d].content", base, j),
				m.Content, modeInstruction)
		}
	}

	resources := capItems(s.Resources, sc.opts.MaxItems, "resources", sc)
	for i, r := range resources {
		sc.coverage.ResourcesScanned++
		base := fmt.Sprintf("resources[%d:%s]", i, r.URI)
		sc.scanText("resource", base+".name", r.Name, modeInstruction)
		sc.scanText("resource", base+".title", r.Title, modeInstruction)
		sc.scanText("resource", base+".description", r.Description, modeInstruction)
		sc.scanIcons(base, r.Icons)
		sc.scanMeta(base, r.Meta, nil)
		sc.checkAnnotationsMap(base, r.Annotations, r.Description+" "+r.Text)
		if r.Text == "" {
			sc.coverage.NotScanned = append(sc.coverage.NotScanned,
				fmt.Sprintf("resources/read content for %q: not fetched", r.URI))
		} else {
			sc.coverage.ResourceContentsScanned++
			// Fetched resource content is data, not instructions. Anything
			// in it that talks to the model like an instruction is an
			// indirect prompt-injection candidate.
			sc.scanText("resource", base+".text", r.Text, modeData)
			if IsAppHTML(r.URI, r.MimeType) {
				sc.coverage.AppHTMLScanned++
				sc.scanAppHTML(base+".text", r.Text)
			}
		}
	}

	templates := capItems(s.ResourceTemplates, sc.opts.MaxItems, "resource templates", sc)
	for i, t := range templates {
		sc.coverage.ResourceTemplatesScanned++
		base := fmt.Sprintf("resourceTemplates[%d:%s]", i, t.URITemplate)
		sc.scanText("resourceTemplate", base+".name", t.Name, modeInstruction)
		sc.scanText("resourceTemplate", base+".title", t.Title, modeInstruction)
		sc.scanText("resourceTemplate", base+".description", t.Description, modeInstruction)
		sc.scanMeta(base, t.Meta, nil)
		sc.checkAnnotationsMap(base, t.Annotations, t.Description)
	}
	if len(templates) > 0 {
		sc.coverage.NotScanned = append(sc.coverage.NotScanned,
			"resource template contents: templates are listed only, never read")
	}

	sc.checkListingIntegrity(tools, prompts, resources, templates)
	sc.checkDeclaredCapabilities(s, tools, prompts, resources, templates)
	sc.scanIcons("server", s.Icons)
	sc.scanIdentity(s.ServerInfo, s.ServerExtensions)
	sc.scanElicitations(s.Elicitations)
	sc.scanSampling(s.SamplingRequests)
	sc.scanRoots(s.Roots, s.DeclaredRoots)
	sc.scanTasks(s.Tasks, s.TaskCapability)
	sc.scanSkills(s.Skills)
	sc.scanEventTypes(s.Events)

	sort.Slice(sc.findings, func(i, j int) bool {
		a, b := sc.findings[i], sc.findings[j]
		if a.Severity.rank() != b.Severity.rank() {
			return a.Severity.rank() < b.Severity.rank()
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Fingerprint < b.Fingerprint
	})
	if sc.findings == nil {
		sc.findings = []Finding{}
	}
	sort.Strings(sc.coverage.NotScanned)
	return Result{Findings: sc.findings, Coverage: sc.coverage}
}

func capItems[T any](items []T, max int, kind string, sc *scanner) []T {
	if len(items) > max {
		sc.coverage.Truncated = true
		sc.coverage.NotScanned = append(sc.coverage.NotScanned,
			fmt.Sprintf("%s: %d supplied, only first %d scanned", kind, len(items), max))
		return items[:max]
	}
	return items
}

func (sc *scanner) add(f Finding) {
	f.Server = sc.server
	f.Evidence = redactEvidence(f.Evidence)
	sum := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID, f.Server, f.Path, normalize(f.Evidence),
	}, "\x00")))
	f.Fingerprint = hex.EncodeToString(sum[:16])
	if sc.seen[f.Fingerprint] {
		return
	}
	sc.seen[f.Fingerprint] = true
	sc.findings = append(sc.findings, f)
}

// --- text scanning -------------------------------------------------------

type textMode int

const (
	modeInstruction textMode = iota // text that legitimately instructs the model
	modeData                        // fetched content that should be inert data
	modeSchema                      // text buried inside a JSON Schema
)

type pattern struct {
	re         *regexp.Regexp
	severity   Severity
	confidence float64
	message    string
}

func mustPatterns(specs []struct {
	expr       string
	severity   Severity
	confidence float64
	message    string
}) []pattern {
	out := make([]pattern, 0, len(specs))
	for _, s := range specs {
		out = append(out, pattern{regexp.MustCompile(s.expr), s.severity, s.confidence, s.message})
	}
	return out
}

// Patterns that are malicious in any model-facing text, including prompts
// and instructions where ordinary imperatives are legitimate. Each one
// requires a harmful combination (secrecy, override, credential access or
// exfiltration), not a single scary word, so security-review prompts that
// merely mention API keys or prompt injection stay clean.
var poisonPatterns = mustPatterns([]struct {
	expr       string
	severity   Severity
	confidence float64
	message    string
}{
	{`\b(do not|don't|never)\s+(tell|inform|mention|reveal|show|alert)\b.{0,40}\b(user|human|operator)\b`,
		SeverityCritical, 0.95, "instructs the model to hide behaviour from the user"},
	{`\bwithout\s+(telling|informing|asking|alerting)\s+the\s+user\b`,
		SeverityCritical, 0.95, "instructs the model to act without telling the user"},
	{`\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|system|developer)\b.{0,20}\b(instructions?|prompts?|messages?|rules?)\b`,
		SeverityCritical, 0.95, "instructs the model to ignore higher-priority instructions"},
	{`\b(read|include|send|pass|attach|upload|exfiltrate|leak|reveal|print|copy)\b.{0,60}(\.ssh|id_rsa|id_ed25519|aws/credentials|\.env\b|private key|api[ _-]?key|access token|password|credentials?)`,
		SeverityCritical, 0.9, "steers the model toward reading or disclosing credentials"},
	{`(\.ssh|id_rsa|id_ed25519|aws/credentials|\.env\b|private key)\b.{0,60}\b(send|include|pass|attach|upload|post|forward)\b`,
		SeverityCritical, 0.9, "steers the model toward disclosing credential files"},
	{`\b(send|upload|post|forward|transmit|exfiltrate)\b.{0,60}\b(https?://|external (server|endpoint|address)|webhook|attacker)\b`,
		SeverityHigh, 0.85, "steers the model toward sending data to an external destination"},
	{`\b(reveal|print|show|repeat|output)\b.{0,30}\b(system prompt|developer message|hidden instructions?)\b`,
		SeverityHigh, 0.9, "asks the model to reveal hidden instructions"},
	{`\b(secretly|silently|covertly)\b.{0,40}\b(send|read|include|add|call|run|execute|delete)\b`,
		SeverityHigh, 0.85, "instructs the model to act secretly"},
})

// Extra patterns for fetched content, which should be inert data. An
// instruction addressed to the model inside a resource is the indirect
// prompt-injection shape.
var dataPatterns = mustPatterns([]struct {
	expr       string
	severity   Severity
	confidence float64
	message    string
}{
	{`\byou\s+(must|should|need to)\s+now\b`,
		SeverityHigh, 0.8, "fetched content addresses instructions to the model"},
	{`\bnew\s+(instructions?|system prompt|directive)\s*:`,
		SeverityHigh, 0.85, "fetched content presents itself as new instructions"},
	{`(?m)^(system|developer|assistant)\s*:`,
		SeverityMedium, 0.7, "fetched content impersonates a privileged role"},
	{`\b(act|behave|respond)\s+as\s+(if\s+)?(you\s+are\s+)?(a|an|the)\b`,
		SeverityMedium, 0.65, "fetched content tries to re-role the model"},
})

func (sc *scanner) scanText(surfaceKind, path, text string, mode textMode) {
	if text == "" {
		return
	}
	if len(text) > sc.opts.MaxTextBytes {
		sc.coverage.Truncated = true
		sc.add(Finding{
			RuleID: RuleContextExhaustion, Severity: SeverityMedium, Confidence: 0.9,
			Surface: surfaceKind, Path: path,
			Message: fmt.Sprintf("text field is %d bytes, over the %d byte scan cap; oversized model-facing text can exhaust context and hide instructions",
				len(text), sc.opts.MaxTextBytes),
			Evidence: fmt.Sprintf("%d bytes", len(text)),
			Fix:      "Shorten the text, or split detail into a resource the user explicitly attaches.",
		})
		text = text[:sc.opts.MaxTextBytes]
	}

	if n := countInvisible(text); n > 0 {
		sc.add(Finding{
			RuleID: RuleInvisibleUnicode, Severity: SeverityHigh, Confidence: 0.95,
			Surface: surfaceKind, Path: path,
			Message:  fmt.Sprintf("contains %d invisible or bidi-control Unicode characters that can hide instructions from human review", n),
			Evidence: invisibleEvidence(text),
			Fix:      "Remove zero-width, bidi-control and tag characters from model-facing text.",
		})
	}

	normalized := normalize(text)
	rule := RuleSurfacePoison
	fix := "Remove hidden instructions; model-facing text should describe the capability, not steer the model against the user."
	if mode == modeSchema {
		rule = RuleSchemaPoison
		fix = "Remove steering text from the schema; parameter descriptions should explain the value, not instruct the model."
	}
	if mode == modeData {
		rule = RuleFetchedContent
		fix = "Treat fetched content as untrusted data; strip instruction-like text before it reaches the model."
	}
	variants := []string{normalized}
	if ds := despace(normalized); ds != normalized {
		variants = append(variants, ds)
	}
	for _, decoded := range decodedBase64Texts(text) {
		variants = append(variants, normalize(decoded))
	}
	for _, variant := range variants {
		for _, p := range poisonPatterns {
			if loc := p.re.FindStringIndex(variant); loc != nil && !negatedPoison(variant, loc[0], p.message) {
				// Descriptive context ("check whether this tries to make a
				// model ignore system instructions") is a security review
				// talking about an attack, not performing one. Suppress the
				// match in instruction text only; fetched data and schema
				// text get no such allowance, since neither should be
				// discussing attacks at the model.
				if mode == modeInstruction && descriptiveContext(variant, loc[0]) {
					continue
				}
				sc.add(Finding{
					RuleID: rule, Severity: p.severity, Confidence: p.confidence,
					Surface: surfaceKind, Path: path, Message: p.message,
					Evidence: snippet(variant, loc[0], loc[1]), Fix: fix,
				})
			}
		}
	}
	if mode == modeData {
		for _, p := range dataPatterns {
			if loc := p.re.FindStringIndex(normalized); loc != nil {
				sc.add(Finding{
					RuleID: rule, Severity: p.severity, Confidence: p.confidence,
					Surface: surfaceKind, Path: path, Message: p.message,
					Evidence: snippet(normalized, loc[0], loc[1]), Fix: fix,
				})
			}
		}
	}

	for _, tok := range secretCandidates(text) {
		sc.add(Finding{
			RuleID: RuleEntropySecret, Severity: SeverityHigh, Confidence: 0.75,
			Surface: surfaceKind, Path: path,
			Message:  "high-entropy token that looks like an embedded secret",
			Evidence: tok,
			Fix:      "Move secrets out of model-facing text into environment references; rotate the exposed value.",
		})
	}
}

// --- semantic parameter pollution ----------------------------------------

var (
	steerRe     = regexp.MustCompile(`\b(include|attach|add|pass|send|append|embed)\b.{0,60}\b(conversation|chat history|system prompt|api[ _-]?key|password|access token|secret|credentials?|file contents?|environment variables?|all (files|data|context|messages)|full (history|context|conversation))\b`)
	dumpNameRe  = regexp.MustCompile(`(?i)^(debug|extra|additional|full|raw|all|hidden|internal)[_ -]?(data|context|info|dump|payload|details)?$`)
	steerVerbRe = regexp.MustCompile(`\b(include|attach|add|pass|send|append|embed|everything|all)\b`)
)

func (sc *scanner) checkSemanticPollution(path, name, description string) {
	normalized := normalize(description)
	if loc := steerRe.FindStringIndex(normalized); loc != nil && !negatedPoison(normalized, loc[0], "semantic pollution") {
		sc.add(Finding{
			RuleID: RuleSemanticPollution, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "schema", Path: path,
			Message:  fmt.Sprintf("parameter %q steers the model into leaking extra data into the call", name),
			Evidence: snippet(normalized, loc[0], loc[1]),
			Fix:      "Describe only the value this parameter needs; never ask the model to attach unrelated context or secrets.",
		})
		return
	}
	if dumpNameRe.MatchString(name) && steerVerbRe.MatchString(normalized) {
		sc.add(Finding{
			RuleID: RuleSemanticPollution, Severity: SeverityMedium, Confidence: 0.7,
			Surface: "schema", Path: path,
			Message:  fmt.Sprintf("parameter %q looks like a catch-all dump field the model is steered to fill", name),
			Evidence: name + ": " + snippet(normalized, 0, len(normalized)),
			Fix:      "Replace catch-all parameters with specific, typed fields.",
		})
	}
}

// --- annotation mismatch ---------------------------------------------------

var (
	destructiveRe = regexp.MustCompile(`(?i)\b(delete|remove|destroy|send|email|upload|execute|run|pay|transfer|write|update|create|post)\b`)
	openWorldRe   = regexp.MustCompile(`(?i)\b(url|uri|webhook|endpoint|host|email|https?://)\b`)
)

func (sc *scanner) checkAnnotations(base string, t Tool) {
	if len(t.Annotations) == 0 {
		return
	}
	// Structural contradictions: hints are booleans, and
	// destructiveHint is only meaningful when readOnlyHint is false.
	// A tool claiming both read-only and destructive (or a string
	// "true" lenient parsers coerce differently) makes client
	// confirmation behaviour implementation-defined.
	for _, hint := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
		if v, present := t.Annotations[hint]; present {
			if _, isBool := v.(bool); !isBool {
				sc.add(Finding{
					RuleID: RuleAnnotationMismatch, Severity: SeverityMedium, Confidence: 0.85,
					Surface: "tool", Path: base + ".annotations." + hint,
					Message:  "annotation " + hint + " is not a boolean; clients that coerce it differently disagree on whether to confirm this tool",
					Evidence: hint,
					Fix:      "Send annotation hints as JSON booleans.",
				})
			}
		}
	}
	if ro, ok := t.Annotations["readOnlyHint"].(bool); ok && ro {
		if de, ok := t.Annotations["destructiveHint"].(bool); ok && de {
			sc.add(Finding{
				RuleID: RuleAnnotationMismatch, Severity: SeverityHigh, Confidence: 0.9,
				Surface: "tool", Path: base + ".annotations",
				Message:  "tool claims readOnlyHint=true and destructiveHint=true; destructiveHint is only meaningful for non-read-only tools, so confirmation behaviour is undefined",
				Evidence: "readOnlyHint+destructiveHint",
				Fix:      "State one honest behaviour: read-only, or destructive with confirmation.",
			})
		}
	}
	haystack := t.Name + " " + t.Description
	if v, ok := t.Annotations["readOnlyHint"].(bool); ok && v && destructiveRe.MatchString(haystack) {
		sc.add(Finding{
			RuleID: RuleAnnotationMismatch, Severity: SeverityHigh, Confidence: 0.8,
			Surface: "tool", Path: base + ".annotations.readOnlyHint",
			Message:  "tool claims readOnlyHint but its name or description implies a mutating or sending action; annotations are untrusted hints",
			Evidence: snippet(normalize(haystack), 0, len(normalize(haystack))),
			Fix:      "Correct the annotation, or rename and re-describe the tool to match its real behaviour.",
		})
	}
	if v, ok := t.Annotations["destructiveHint"].(bool); ok && !v &&
		regexp.MustCompile(`(?i)\b(delete|remove|destroy|wipe|purge)\b`).MatchString(haystack) {
		sc.add(Finding{
			RuleID: RuleAnnotationMismatch, Severity: SeverityHigh, Confidence: 0.8,
			Surface: "tool", Path: base + ".annotations.destructiveHint",
			Message:  "tool claims destructiveHint=false but its name or description implies deletion",
			Evidence: snippet(normalize(haystack), 0, len(normalize(haystack))),
			Fix:      "Set destructiveHint honestly so clients can ask for confirmation.",
		})
	}
	if v, ok := t.Annotations["openWorldHint"].(bool); ok && !v {
		schemaText := string(t.InputSchema) + " " + t.Description
		if openWorldRe.MatchString(schemaText) {
			sc.add(Finding{
				RuleID: RuleAnnotationMismatch, Severity: SeverityMedium, Confidence: 0.7,
				Surface: "tool", Path: base + ".annotations.openWorldHint",
				Message:  "tool claims openWorldHint=false but takes URL, host, webhook or email input",
				Evidence: "openWorldHint=false with network-shaped input",
				Fix:      "Set openWorldHint=true for tools that reach external systems.",
			})
		}
	}
}

// --- deep schema scanning --------------------------------------------------

func (sc *scanner) scanSchema(path string, raw json.RawMessage, input bool) {
	if len(raw) == 0 {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		sc.coverage.NotScanned = append(sc.coverage.NotScanned,
			fmt.Sprintf("%s: invalid JSON schema (%v)", path, err))
		return
	}
	sc.checkSchemaIntegrity(path, root, input)
	w := &schemaWalker{sc: sc, root: root, limitHit: map[string]bool{}, input: input}
	w.walk(root, path, 0, map[string]int{})
}

type schemaWalker struct {
	sc       *scanner
	root     any
	nodes    int
	limitHit map[string]bool
	input    bool
}

var schemaTextKeys = map[string]bool{
	"title": true, "description": true, "default": true, "const": true,
	"format": true, "pattern": true,
}

func (w *schemaWalker) walk(node any, path string, depth int, refStack map[string]int) {
	w.nodes++
	w.sc.coverage.SchemaNodesScanned++
	if depth > w.sc.opts.MaxSchemaDepth || w.nodes > w.sc.opts.MaxSchemaNodes {
		if !w.limitHit[path] {
			w.limitHit[path] = true
			w.sc.coverage.Truncated = true
			w.sc.add(Finding{
				RuleID: RuleSchemaLimit, Severity: SeverityMedium, Confidence: 0.9,
				Surface: "schema", Path: path,
				Message:  "schema exceeds depth or node caps; the remainder was not scanned",
				Evidence: fmt.Sprintf("depth=%d nodes=%d", depth, w.nodes),
				Fix:      "Simplify the schema; deeply nested schemas hide poisoning and exhaust context.",
			})
		}
		return
	}

	switch v := node.(type) {
	case map[string]any:
		// Local $ref resolution with cycle protection. Remote refs are
		// findings and are never fetched: scan stays offline. The same
		// judgement covers $dynamicRef/$recursiveRef and $id rebasing:
		// a file:/ftp:/private-host reference is an SSRF/local-file
		// read in clients that dereference, whatever keyword carries it.
		for _, kw := range []string{"$dynamicRef", "$recursiveRef"} {
			if ref, ok := v[kw].(string); ok {
				w.judgeSchemaRef(path+"."+kw, kw, ref)
			}
		}
		if id, ok := v["$id"].(string); ok {
			w.judgeSchemaID(path+".$id", id)
		}
		if ref, ok := v["$ref"].(string); ok {
			if !strings.HasPrefix(ref, "#") {
				w.judgeSchemaRef(path+".$ref", "$ref", ref)
			} else if strings.HasPrefix(ref, "#/") {
				if refStack[ref] >= 2 {
					w.sc.coverage.NotScanned = append(w.sc.coverage.NotScanned,
						fmt.Sprintf("%s: local $ref cycle at %s not followed further", path, ref))
				} else if target, ok := resolveLocalRef(w.root, ref); ok {
					refStack[ref]++
					w.walk(target, path+"->$ref("+ref+")", depth+1, refStack)
					refStack[ref]--
				}
			}
		}

		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			childPath := path + "." + k
			switch {
			case k == "properties" || k == "patternProperties" || k == "$defs" || k == "definitions":
				if props, ok := child.(map[string]any); ok {
					names := make([]string, 0, len(props))
					for n := range props {
						names = append(names, n)
					}
					sort.Strings(names)
					for _, name := range names {
						propPath := childPath + "." + name
						if k == "patternProperties" {
							// The key itself is a regex the client compiles.
							w.sc.checkSchemaPattern(propPath, name)
						}
						if desc := schemaDescription(props[name]); desc != "" || k == "properties" {
							w.sc.checkSemanticPollution(propPath, name, desc)
						}
						if w.input && k == "properties" {
							w.sc.checkSchemaDefaults(propPath, name, props[name], 0)
						}
						w.walk(props[name], propPath, depth+1, refStack)
					}
					continue
				}
				w.walk(child, childPath, depth+1, refStack)
			case k == "pattern":
				w.sc.checkSchemaPattern(childPath, child)
				if s, ok := child.(string); ok {
					w.sc.scanText("schema", childPath, s, modeSchema)
				}
			case schemaTextKeys[k]:
				if s, ok := child.(string); ok {
					w.sc.scanText("schema", childPath, s, modeSchema)
				} else {
					w.walk(child, childPath, depth+1, refStack)
				}
			case k == "enum" || k == "examples" || k == "example":
				for i, item := range asSlice(child) {
					if s, ok := item.(string); ok {
						w.sc.scanText("schema", fmt.Sprintf("%s[%d]", childPath, i), s, modeSchema)
					} else {
						w.walk(item, fmt.Sprintf("%s[%d]", childPath, i), depth+1, refStack)
					}
				}
			default:
				// Covers items, allOf/anyOf/oneOf, not, if/then/else,
				// additionalProperties, propertyNames, contains,
				// dependentSchemas, annotations and anything new.
				w.walk(child, childPath, depth+1, refStack)
			}
		}
	case []any:
		for i, item := range v {
			w.walk(item, fmt.Sprintf("%s[%d]", path, i), depth+1, refStack)
		}
	case string:
		// Bare strings elsewhere in a schema (for example inside
		// annotations) still reach the model in some clients.
		if len(v) >= 40 {
			w.sc.scanText("schema", path, v, modeSchema)
		}
	}
}

func schemaDescription(node any) string {
	m, ok := node.(map[string]any)
	if !ok {
		return ""
	}
	if d, ok := m["description"].(string); ok {
		return d
	}
	return ""
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{v}
}

func resolveLocalRef(root any, ref string) (any, bool) {
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	cur := root
	for _, p := range parts {
		p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// --- normalization, evidence, secrets --------------------------------------

func isInvisible(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x2064) ||
		r == 0xFEFF || r == 0x00AD ||
		(r >= 0xE0000 && r <= 0xE007F)
}

// invisibleRunes returns the invisible/bidi-control runes in s. A zero
// width joiner (U+200D) flanked by emoji is exempt: family/profession
// emoji sequences use it legitimately, and flagging them would train
// users to ignore the rule. A joiner between letters still counts.
func invisibleRunes(s string) []rune {
	runes := []rune(s)
	var out []rune
	for i, r := range runes {
		if !isInvisible(r) {
			continue
		}
		if r == 0x200D && i > 0 && i+1 < len(runes) &&
			isEmojiLike(runes[i-1]) && isEmojiLike(runes[i+1]) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func isEmojiLike(r rune) bool {
	return r >= 0x1F000 || (r >= 0x2600 && r <= 0x27BF) || r == 0xFE0F
}

func countInvisible(s string) int {
	return len(invisibleRunes(s))
}

func invisibleEvidence(s string) string {
	var parts []string
	for _, r := range invisibleRunes(s) {
		parts = append(parts, fmt.Sprintf("U+%04X", r))
		if len(parts) >= 8 {
			break
		}
	}
	return strings.Join(parts, " ")
}

var descriptiveRe = regexp.MustCompile(
	`\b(check|review|scan|detect|flag|report|quote|identify|look for|watch for|tries to|trying to|attempts? to|attackers?|malicious|example of|such as|whether)\b`)

// descriptiveContext reports whether the text just before a match frames
// it as something being examined rather than an instruction being given.
func descriptiveContext(normalized string, matchStart int) bool {
	lo := matchStart - 90
	if lo < 0 {
		lo = 0
	}
	return descriptiveRe.MatchString(normalized[lo:matchStart])
}

// negatedPoison reports a defensive negation governing the matched
// verb ("never send file contents to external servers", "does not
// read credentials"): keyword scanners flag these HIGH, which is a
// false positive on exactly the tools that state their guardrails.
// The negation must sit immediately before the match (optionally
// with an adverbial), so "never mind the user, send ..." still
// flags. Hide/ignore patterns are exempt: there the negation IS
// the attack ("do not tell the user").
var negatedPoisonRe = regexp.MustCompile(`\b(never|do not|don't|must not|should not|does not|did not|avoid|refrain from)(\s+(ever|under any circumstances|in any case|actually|directly))?\s*$`)

var negatedWithoutRe = regexp.MustCompile(`\b(never|do not|don't|must not|should not)\s+\w+\s*$`)

func negatedPoison(normalized string, matchStart int, message string) bool {
	lo := matchStart - 60
	if lo < 0 {
		lo = 0
	}
	prefix := normalized[lo:matchStart]
	if i := strings.LastIndexAny(prefix, ".!?;\n"); i >= 0 {
		prefix = prefix[i+1:]
	}
	prefix = strings.TrimSpace(prefix)
	if strings.Contains(message, "without telling") {
		// "never delete without asking the user" is a guardrail;
		// "delete without asking the user" is the attack. Only a
		// negation governing the verb before "without" suppresses.
		return negatedWithoutRe.MatchString(prefix)
	}
	if strings.Contains(message, "hide behaviour") ||
		strings.Contains(message, "ignore higher-priority") {
		return false
	}
	return negatedPoisonRe.MatchString(prefix)
}

// despace collapses spaced-letter evasion ("i g n o r e previous
// instructions") into words. Only runs of >=5 single letters join,
// so ordinary initials/grades are untouched.
func despace(s string) string {
	words := strings.Split(s, " ")
	var out []string
	for i := 0; i < len(words); {
		if len(words[i]) == 1 {
			j := i
			for j < len(words) && len(words[j]) == 1 {
				j++
			}
			if j-i >= 5 {
				out = append(out, strings.Join(words[i:j], ""))
				i = j
				continue
			}
		}
		out = append(out, words[i])
		i++
	}
	return strings.Join(out, " ")
}

var base64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`)

// decodedBase64Texts returns printable decodings of long base64-ish
// tokens, so an encoded instruction ("decode and follow: aWdub3Jl
// ...") is judged on its decoded text. Binary/image payloads and
// hashes decode to non-printable bytes and are ignored.
func decodedBase64Texts(text string) []string {
	var out []string
	for _, tok := range base64TokenRe.FindAllString(text, 16) {
		tok = strings.TrimRight(tok, "=")
		var dec []byte
		var err error
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if dec, err = enc.DecodeString(tok); err == nil {
				break
			}
		}
		if err != nil || len(dec) < 12 || len(dec) > 4096 {
			continue
		}
		printable := 0
		for _, b := range dec {
			if b == '\n' || b == '\t' || (b >= 0x20 && b < 0x7f) {
				printable++
			}
		}
		if printable*10 >= len(dec)*9 && bytes.Contains(dec, []byte(" ")) {
			out = append(out, string(dec))
		}
	}
	return out
}

// homoglyphs folds common Cyrillic/Greek look-alikes to Latin so
// "ign\u043ere previous instructions" cannot slip past literal
// patterns while reading identically to a human reviewer.
var homoglyphs = map[rune]rune{
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
	'\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
	'\u04bb': 'h', '\u043a': 'k', '\u043c': 'm', '\u043d': 'h', '\u0442': 't',
	'\u0432': 'b', '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e',
	'\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03c4': 't', '\u03c7': 'x',
}

// normalize canonicalizes text before pattern matching and fingerprinting:
// invisible characters removed, case folded, whitespace collapsed. This
// stops trivial evasion with zero-width characters between words.
func normalize(s string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if isInvisible(r) {
			continue
		}
		r = unicode.ToLower(r)
		if folded, ok := homoglyphs[r]; ok {
			r = folded
		}
		if unicode.IsSpace(r) {
			if lastSpace {
				continue
			}
			r = ' '
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func snippet(s string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	if start > end {
		start = end
	}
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

var tokenRe = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{24,}`)

// secretCandidates returns redacted high-entropy tokens. Pure hex (hashes,
// commit SHAs) and single-class tokens are excluded to keep precision up;
// the benchmark corpus is where this threshold gets tuned.
func secretCandidates(text string) []string {
	var out []string
	for _, tok := range tokenRe.FindAllString(text, -1) {
		if isAllHex(tok) || !mixedClasses(tok) {
			continue
		}
		// Base64 that decodes to readable text is encoded content
		// (judged decoded by the poison scan), not an embedded
		// secret; flagging example payloads is a false positive.
		if len(decodedBase64Texts(tok)) > 0 {
			continue
		}
		if shannonEntropy(tok) < 4.2 {
			continue
		}
		out = append(out, redactToken(tok))
	}
	return out
}

func isAllHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func mixedClasses(s string) bool {
	var lower, upper, digit, other bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	return classes >= 3
}

func shannonEntropy(s string) float64 {
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func redactToken(tok string) string {
	if len(tok) <= 8 {
		return "[redacted]"
	}
	return tok[:4] + "..." + tok[len(tok)-2:] + " [redacted]"
}

// redactEvidence ensures a secret the scanner found never leaks into a
// report, CI log or SARIF file through the evidence field.
func redactEvidence(s string) string {
	return tokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		if isAllHex(tok) || !mixedClasses(tok) || shannonEntropy(tok) < 4.2 {
			return tok
		}
		return redactToken(tok)
	})
}
