package toxicflow

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Multi-turn chaining analysis.
//
// Static capability combination asks whether dangerous tools coexist.
// Chaining asks the sharper question: over several model turns, can data
// labels propagate from an untrusted source, through sensitive reads, to
// a sink that sends, executes or destroys? The model carries context
// between turns, so labels accumulate: once untrusted content is in
// context it can steer every later call, and once sensitive data is in
// context any later sender can exfiltrate it.
//
// The search is a bounded BFS over label states, reporting the shortest
// concrete tool sequence that reaches each dangerous sink shape. That
// sequence is the evidence a reviewer needs, not just a capability list.

type label int

const (
	labelUntrusted label = 1 << iota
	labelSensitive
)

type chainState struct {
	labels label
	path   []string // server/tool refs, in turn order
}

// ChainFinding is one reachable multi-turn chain.
type ChainFinding struct {
	RuleID      string   `json:"ruleId"`
	Severity    string   `json:"severity"`
	Confidence  float64  `json:"confidence"`
	Message     string   `json:"message"`
	Chain       []string `json:"chain"` // tool refs in turn order
	Fix         string   `json:"fix"`
	Fingerprint string   `json:"fingerprint"`
}

// AnalyseChains finds shortest multi-turn chains from untrusted input to
// dangerous sinks. maxTurns bounds the search (default 4, hard cap 8);
// the state space is tiny because only label sets matter, not orderings
// beyond the first time each label set is reached.
func AnalyseChains(setup Setup, maxTurns int) []ChainFinding {
	if maxTurns <= 0 {
		maxTurns = 4
	}
	if maxTurns > 8 {
		maxTurns = 8
	}
	var tools []ClassifiedTool
	for _, srv := range setup.Servers {
		for _, t := range srv.Tools {
			tools = append(tools, Classify(srv.Name, t))
		}
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].ref() < tools[j].ref() })

	type sink struct {
		rule     string
		severity string
		needs    label
		test     func(ClassifiedTool) bool
		message  string
		fix      string
	}
	sinks := []sink{
		{
			rule: RuleToxicFlow, severity: "critical",
			needs: labelUntrusted | labelSensitive,
			test:  func(ct ClassifiedTool) bool { return ct.has(CapSendsExternal) },
			message: "multi-turn exfiltration chain: untrusted content enters context, " +
				"sensitive data is read, then an external sender can be steered to leak it",
			fix: "Break the chain: sandbox untrusted content as data, scope sensitive reads, or confirm before external sends.",
		},
		{
			rule: RuleUntrustedExecute, severity: "high",
			needs: labelUntrusted,
			test:  func(ct ClassifiedTool) bool { return ct.has(CapExecutes) },
			message: "multi-turn execution chain: untrusted content enters context, " +
				"then an execution tool can be steered by it",
			fix: "Sandbox execution and allowlist commands; fetched content must not choose commands.",
		},
		{
			rule: RuleConfusedDeputy, severity: "high",
			needs: labelUntrusted,
			test:  func(ct ClassifiedTool) bool { return ct.has(CapWrites) },
			message: "multi-turn destructive chain: untrusted content enters context, " +
				"then a write/delete tool can be steered by it",
			fix: "Require confirmation for destructive actions after untrusted content is in context.",
		},
	}

	var findings []ChainFinding
	for _, sk := range sinks {
		if chain, ok := shortestChain(tools, sk.needs, sk.test, maxTurns); ok {
			sum := sha256.Sum256([]byte(sk.rule + "\x00" + strings.Join(chain, "\x00")))
			findings = append(findings, ChainFinding{
				RuleID:      sk.rule,
				Severity:    sk.severity,
				Confidence:  0.8,
				Message:     sk.message,
				Chain:       chain,
				Fix:         sk.fix,
				Fingerprint: hex.EncodeToString(sum[:16]),
			})
		}
	}
	if findings == nil {
		findings = []ChainFinding{}
	}
	return findings
}

// shortestChain BFS-searches label states. A turn invokes one tool:
// untrusted-input tools add labelUntrusted, sensitive readers add
// labelSensitive. The chain completes when a sink tool is invoked while
// the required labels are already in context. A single tool that is both
// source and sink still needs a later turn to be steered, so the sink
// check uses labels from before the sink turn.
func shortestChain(tools []ClassifiedTool, needs label, isSink func(ClassifiedTool) bool, maxTurns int) ([]string, bool) {
	frontier := []chainState{{labels: 0}}
	// Keep several distinct paths per label set: the first path to a
	// label set may run through the very sink tool the chain needs to
	// end at, while another path to the same labels does not.
	pathsPerLabel := map[label]int{0: 1}
	seenPath := map[string]bool{"": true}
	for turn := 0; turn < maxTurns; turn++ {
		var next []chainState
		for _, st := range frontier {
			// Can a sink fire with the labels already in context?
			if st.labels&needs == needs && len(st.path) > 0 {
				for _, ct := range tools {
					if isSink(ct) && !contains(st.path, ct.ref()) {
						return append(append([]string{}, st.path...), ct.ref()), true
					}
				}
			}
			if turn == maxTurns-1 {
				continue
			}
			for _, ct := range tools {
				labels := st.labels
				if ct.has(CapUntrustedInput) {
					labels |= labelUntrusted
				}
				if isSensitive(ct) {
					labels |= labelSensitive
				}
				if labels == st.labels || pathsPerLabel[labels] >= 8 {
					continue
				}
				path := append(append([]string{}, st.path...), ct.ref())
				key := strings.Join(path, "\x00")
				if seenPath[key] {
					continue
				}
				seenPath[key] = true
				pathsPerLabel[labels]++
				next = append(next, chainState{labels: labels, path: path})
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	return nil, false
}

func contains(items []string, s string) bool {
	for _, i := range items {
		if i == s {
			return true
		}
	}
	return false
}
