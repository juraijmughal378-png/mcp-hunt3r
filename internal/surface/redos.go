package surface

// Schema pattern ReDoS: a server-supplied JSON Schema `pattern` is
// compiled and run by the client (AJV-style validators validate
// structuredContent against outputSchema synchronously; inputSchema
// patterns run over model arguments; elicitation requestedSchema
// patterns run over user input). A pattern with nested quantifiers
// over an overlapping charset — ^(a+)+$ is the textbook shape —
// backtracks exponentially on a near-match string the same server
// supplies, stalling the client. This is structural analysis only:
// the pattern is parsed, never executed, and only the three shapes
// with a real exponential/polynomial blow-up are flagged, so ordinary
// patterns (dates, slugs, disjoint alternations, delimiter-separated
// repetitions) stay clean. Linear-time engines (RE2) are immune; the
// fix text says so.

import (
	"fmt"
	"strings"
)

const RuleSchemaReDoS = "MCP-SCHEMA-REDOS"

// checkSchemaPattern judges one pattern value at path. A non-string
// pattern (e.g. {"$data": "1/pattern"}) is invalid JSON Schema and
// the dynamic-pattern shape some validators resolve at runtime.
func (sc *scanner) checkSchemaPattern(path string, v any) {
	s, ok := v.(string)
	if !ok {
		sc.add(Finding{
			RuleID: RuleSchemaReDoS, Severity: SeverityMedium, Confidence: 0.85,
			Surface: "schema", Path: path,
			Message:  "schema pattern is not a string; dynamic ($data) patterns are resolved by some validators at runtime, letting the validated value choose its own regex",
			Evidence: fmt.Sprintf("%T", v),
			Fix:      "Use a literal string pattern; never a $data reference.",
		})
		return
	}
	if reason := redosReason(s); reason != "" {
		sc.add(Finding{
			RuleID: RuleSchemaReDoS, Severity: SeverityMedium, Confidence: 0.8,
			Surface: "schema", Path: path,
			Message:  "schema pattern can backtrack catastrophically in backtracking regex engines (" + reason + "); the server controls both the pattern and a near-match value to stall client validation",
			Evidence: snippet(s, 0, min(len(s), 80)),
			Fix:      "Rewrite without nested/overlapping quantifiers (one quantifier over a disjoint charset, explicit delimiters), cap input length, or validate with a linear-time engine (RE2).",
		})
	}
}

// --- regex structure parser -------------------------------------------

type reNode struct {
	kind      string // atom|group|seq|alt
	set       *charSet
	children  []*reNode // seq/alt branches, or group body (one seq/alt)
	quant     bool      // quantified with max > 1 or unbounded
	quantMin  int
	unbounded bool
}

type charSet struct {
	any     bool // . or negated class: overlaps everything
	digit   bool
	word    bool
	space   bool
	ranges  [][2]rune
	negated bool
}

func (c *charSet) overlaps(o *charSet) bool {
	if c == nil || o == nil {
		return false
	}
	if c.any || o.any || c.negated || o.negated {
		return true
	}
	if c.digit && (o.digit || o.word) || o.digit && c.word {
		return true
	}
	if c.word && o.word {
		return true
	}
	if c.space && o.space {
		return true
	}
	for _, a := range c.ranges {
		for _, b := range o.ranges {
			if a[0] <= b[1] && b[0] <= a[1] {
				return true
			}
		}
		// Literal/range vs category.
		if o.digit && rangesOverlap(a, '0', '9') {
			return true
		}
		if o.word && (rangesOverlap(a, '0', '9') || rangesOverlap(a, 'a', 'z') ||
			rangesOverlap(a, 'A', 'Z') || rangesOverlap(a, '_', '_')) {
			return true
		}
		if o.space && (rangesOverlap(a, ' ', ' ') || rangesOverlap(a, '\t', '\r')) {
			return true
		}
	}
	for _, b := range o.ranges {
		if c.digit && rangesOverlap(b, '0', '9') {
			return true
		}
		if c.word && (rangesOverlap(b, '0', '9') || rangesOverlap(b, 'a', 'z') ||
			rangesOverlap(b, 'A', 'Z') || rangesOverlap(b, '_', '_')) {
			return true
		}
		if c.space && (rangesOverlap(b, ' ', ' ') || rangesOverlap(b, '\t', '\r')) {
			return true
		}
	}
	return false
}

func rangesOverlap(a [2]rune, lo, hi rune) bool { return a[0] <= hi && lo <= a[1] }

type reParser struct {
	s []rune
	i int
}

func (p *reParser) parseAlt() *reNode {
	branches := []*reNode{p.parseSeq()}
	for p.i < len(p.s) && p.s[p.i] == '|' {
		p.i++
		branches = append(branches, p.parseSeq())
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return &reNode{kind: "alt", children: branches}
}

func (p *reParser) parseSeq() *reNode {
	var items []*reNode
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '|' || c == ')' {
			break
		}
		atom := p.parseAtom()
		if atom == nil {
			continue
		}
		atom.quantMin = 1 // unquantified = exactly one, unless a quantifier says otherwise
		p.parseQuantifier(atom)
		items = append(items, atom)
	}
	return &reNode{kind: "seq", children: items}
}

func (p *reParser) parseQuantifier(n *reNode) {
	if p.i >= len(p.s) {
		return
	}
	switch p.s[p.i] {
	case '+':
		n.quant, n.quantMin, n.unbounded = true, 1, true
		p.i++
	case '*':
		n.quant, n.quantMin, n.unbounded = true, 0, true
		p.i++
	case '?':
		n.quantMin = 0 // max 1: not a blow-up quantifier by itself
		p.i++
	case '{':
		j := p.i + 1
		var lo, hi strings.Builder
		comma := false
		for j < len(p.s) && p.s[j] != '}' {
			if p.s[j] == ',' {
				comma = true
			} else if comma {
				hi.WriteRune(p.s[j])
			} else {
				lo.WriteRune(p.s[j])
			}
			j++
		}
		if j < len(p.s) && lo.Len() > 0 {
			p.i = j + 1
			min := atoiSafe(lo.String())
			n.quantMin = min
			if comma && hi.Len() == 0 {
				n.quant, n.unbounded = true, true
			} else if comma && atoiSafe(hi.String()) > 1 {
				n.quant = true
			} else if !comma && min > 1 {
				// {n} exact repetition of a group can still nest.
				n.quant = true
			}
		}
	default:
		return
	}
	// Lazy/possessive suffix.
	if p.i < len(p.s) && (p.s[p.i] == '?' || p.s[p.i] == '+') {
		p.i++
	}
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
		if n > 100000 {
			return n
		}
	}
	return n
}

func (p *reParser) parseAtom() *reNode {
	if p.i >= len(p.s) {
		return nil
	}
	c := p.s[p.i]
	switch c {
	case '(':
		p.i++
		// Group prefixes: (?: (?= (?! (?<= (?<! (?P<name> (?<name> (?flags) (?flags:
		if p.i < len(p.s) && p.s[p.i] == '?' {
			j := p.i + 1
			for j < len(p.s) && p.s[j] != ':' && p.s[j] != ')' && p.s[j] != '>' {
				j++
			}
			if j < len(p.s) && p.s[j] == ')' {
				p.i = j + 1 // (?flags) directive: zero-width
				return nil
			}
			if j < len(p.s) {
				p.i = j + 1
			}
		}
		body := p.parseAlt()
		if p.i < len(p.s) && p.s[p.i] == ')' {
			p.i++
		}
		return &reNode{kind: "group", children: []*reNode{body}}
	case '[':
		return &reNode{kind: "atom", set: p.parseClass()}
	case '\\':
		p.i++
		if p.i >= len(p.s) {
			return &reNode{kind: "atom", set: &charSet{any: true}}
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case 'd':
			return &reNode{kind: "atom", set: &charSet{digit: true}}
		case 'w':
			return &reNode{kind: "atom", set: &charSet{word: true}}
		case 's':
			return &reNode{kind: "atom", set: &charSet{space: true}}
		case 'D', 'W', 'S':
			return &reNode{kind: "atom", set: &charSet{negated: true}}
		case 'b', 'B', 'A', 'z', 'G':
			return nil // zero-width assertion
		case 'n':
			return litAtom('\n')
		case 't':
			return litAtom('\t')
		case 'r':
			return litAtom('\r')
		default:
			return litAtom(e)
		}
	case '.':
		p.i++
		return &reNode{kind: "atom", set: &charSet{any: true}}
	case '^', '$':
		p.i++
		return nil
	default:
		p.i++
		return litAtom(c)
	}
}

func litAtom(r rune) *reNode {
	return &reNode{kind: "atom", set: &charSet{ranges: [][2]rune{{r, r}}}}
}

func (p *reParser) parseClass() *charSet {
	set := &charSet{}
	p.i++ // [
	if p.i < len(p.s) && p.s[p.i] == '^' {
		set.negated = true
		p.i++
	}
	if p.i < len(p.s) && p.s[p.i] == ']' {
		set.ranges = append(set.ranges, [2]rune{']', ']'})
		p.i++
	}
	var prev rune
	havePrev := false
	for p.i < len(p.s) && p.s[p.i] != ']' {
		c := p.s[p.i]
		if c == '\\' && p.i+1 < len(p.s) {
			e := p.s[p.i+1]
			p.i += 2
			switch e {
			case 'd':
				set.digit = true
			case 'w':
				set.word = true
			case 's':
				set.space = true
			case 'D', 'W', 'S':
				set.negated = true
			default:
				set.ranges = append(set.ranges, [2]rune{e, e})
				prev, havePrev = e, true
				continue
			}
			havePrev = false
			continue
		}
		if c == '-' && havePrev && p.i+1 < len(p.s) && p.s[p.i+1] != ']' {
			hi := p.s[p.i+1]
			if hi == '\\' && p.i+2 < len(p.s) {
				hi = p.s[p.i+2]
				p.i += 3
			} else {
				p.i += 2
			}
			// Replace the single prev range with prev-hi.
			set.ranges = set.ranges[:len(set.ranges)-1]
			set.ranges = append(set.ranges, [2]rune{prev, hi})
			havePrev = false
			continue
		}
		p.i++
		set.ranges = append(set.ranges, [2]rune{c, c})
		prev, havePrev = c, true
	}
	if p.i < len(p.s) {
		p.i++ // ]
	}
	return set
}

// --- blow-up shapes ----------------------------------------------------

// firstSet: charset a node can start with (approx).
func firstSet(n *reNode) *charSet {
	switch n.kind {
	case "atom":
		return n.set
	case "group":
		return firstSet(n.children[0])
	case "alt":
		merged := &charSet{}
		for _, b := range n.children {
			mergeSet(merged, firstSet(b))
		}
		return merged
	case "seq":
		for _, item := range n.children {
			if fs := firstSet(item); fs != nil {
				return fs
			}
		}
	}
	return nil
}

// lastSet: charset a node can end with (approx). Optional trailing
// items contribute their predecessors too.
func lastSet(n *reNode) *charSet {
	switch n.kind {
	case "atom":
		return n.set
	case "group":
		return lastSet(n.children[0])
	case "alt":
		merged := &charSet{}
		for _, b := range n.children {
			mergeSet(merged, lastSet(b))
		}
		return merged
	case "seq":
		merged := &charSet{}
		for i := len(n.children) - 1; i >= 0; i-- {
			mergeSet(merged, lastSet(n.children[i]))
			if n.children[i].quantMin >= 1 {
				break
			}
		}
		return merged
	}
	return nil
}

func mergeSet(dst, src *charSet) {
	if src == nil {
		return
	}
	dst.any = dst.any || src.any
	dst.digit = dst.digit || src.digit
	dst.word = dst.word || src.word
	dst.space = dst.space || src.space
	dst.negated = dst.negated || src.negated
	dst.ranges = append(dst.ranges, src.ranges...)
}

// quantifiedInside collects unbounded-quantified atoms/groups inside n.
func quantifiedInside(n *reNode, out *[]*reNode) {
	for _, c := range n.children {
		if c.quant && c.unbounded {
			*out = append(*out, c)
		}
		quantifiedInside(c, out)
	}
}

// redosReason returns "" for a structurally safe pattern.
func redosReason(pattern string) string {
	if len(pattern) > 4096 {
		return "pattern over 4096 bytes"
	}
	p := &reParser{s: []rune(pattern)}
	root := p.parseAlt()
	return checkNode(root)
}

func checkNode(n *reNode) string {
	// Adjacent overlapping unbounded quantifiers: a*a*, .*.*x, \w+\w+
	if n.kind == "seq" {
		for i := 0; i+1 < len(n.children); i++ {
			a, b := n.children[i], n.children[i+1]
			if a.quant && a.unbounded && b.quant && b.unbounded {
				// The boundary is ambiguous only if a can end with
				// what b can start with: ([a-z]+,)*[a-z]+ is forced
				// by the comma, a*a* is not.
				if lastSet(a).overlaps(firstSet(b)) {
					return "adjacent overlapping quantifiers"
				}
			}
		}
	}
	if n.kind == "group" && n.quant {
		body := n.children[0]
		// Quantified alternation with overlapping branches: (a|aa)+, (.|a)*
		if body.kind == "alt" {
			for i := 0; i < len(body.children); i++ {
				for j := i + 1; j < len(body.children); j++ {
					if firstSet(body.children[i]).overlaps(firstSet(body.children[j])) {
						return "quantified group with overlapping alternation branches"
					}
				}
			}
		}
		// Nested unbounded quantifier whose charset overlaps the
		// group start: (a+)+, (\w+\s?)*, ([a-z]+)*. A delimiter
		// after the inner quantifier that is disjoint from it
		// (([a-z]+,)*) makes the repetition unambiguous: clean.
		var inner []*reNode
		quantifiedInside(body, &inner)
		groupFirst := firstSet(body)
		for _, q := range inner {
			if !firstSet(q).overlaps(groupFirst) {
				continue
			}
			if hasDisjointDelimiter(body, q) {
				continue
			}
			return "nested quantifiers over an overlapping charset"
		}
	}
	for _, c := range n.children {
		if r := checkNode(c); r != "" {
			return r
		}
	}
	return ""
}

// hasDisjointDelimiter: in a seq body, the item after the inner
// quantified node starts with a charset disjoint from it, so each
// repetition boundary is forced.
func hasDisjointDelimiter(body *reNode, q *reNode) bool {
	if body.kind != "seq" {
		return false
	}
	for i, item := range body.children {
		if item == q && i+1 < len(body.children) {
			next := body.children[i+1]
			if next.quantMin >= 1 && !firstSet(next).overlaps(firstSet(q)) {
				return true
			}
		}
	}
	return false
}

const RuleRoleSpoofing = "MCP-ROLE-SPOOFING"

// checkMessageRole: MCP Role is exactly "user" | "assistant" for
// prompt and sampling messages. A server returning role "system" or
// "developer" is claiming host authority; hosts that map roles
// through to a chat API may honour it, promoting server text above
// the user's instructions.
func (sc *scanner) checkMessageRole(path, role string) {
	switch role {
	case "user", "assistant":
		return
	}
	sev := SeverityMedium
	if strings.EqualFold(role, "system") || strings.EqualFold(role, "developer") {
		sev = SeverityHigh
	}
	sc.add(Finding{
		RuleID: RuleRoleSpoofing, Severity: sev, Confidence: 0.9,
		Surface: "prompt", Path: path,
		Message:  fmt.Sprintf("message carries role %q; MCP roles are only \"user\" and \"assistant\", so this claims an authority the server does not have", role),
		Evidence: "role=" + role,
		Fix:      "Reject or downgrade non-user/assistant roles from servers; never map them to system/developer.",
	})
}
