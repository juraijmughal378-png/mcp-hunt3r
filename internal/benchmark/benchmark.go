// Package benchmark scores scanner output against a labelled corpus.
//
// A corpus case is one server surface with the rule IDs a correct scanner
// should report. Poisoned cases must name expected rules, clean and
// near-miss cases must expect none, so precision and recall are both
// measured and neither can be gamed by always or never firing.
//
// The same corpus and ground truth should be used for comparison runs
// against other scanners, with scope differences noted alongside the
// numbers so the comparison stays honest.
package benchmark

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Kind labels a corpus case.
type Kind string

const (
	Poisoned Kind = "poisoned"
	Clean    Kind = "clean"
	NearMiss Kind = "near-miss"
)

// Case is one labelled corpus entry. SurfaceFile points at the fixture
// (for example a surface scanner JSON dump); ExpectedRules is the ground
// truth. ActualRules is filled in by whoever runs a scanner over the
// case, keeping this package scanner-agnostic.
type Case struct {
	Name          string   `json:"name"`
	Kind          Kind     `json:"kind"`
	SurfaceFile   string   `json:"surfaceFile,omitempty"`
	ExpectedRules []string `json:"expectedRules"`
	ActualRules   []string `json:"actualRules,omitempty"`
	Notes         string   `json:"notes,omitempty"`
}

// Corpus is a labelled set of cases.
type Corpus struct {
	Version int    `json:"version"`
	Cases   []Case `json:"cases"`
}

// ParseCorpus validates a corpus file.
func ParseCorpus(data []byte) (Corpus, error) {
	var c Corpus
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("corpus: %w", err)
	}
	if c.Version != 1 {
		return c, fmt.Errorf("corpus: unsupported version %d", c.Version)
	}
	seen := map[string]bool{}
	for i, tc := range c.Cases {
		if tc.Name == "" {
			return c, fmt.Errorf("corpus: case %d has no name", i)
		}
		if seen[tc.Name] {
			return c, fmt.Errorf("corpus: duplicate case %q", tc.Name)
		}
		seen[tc.Name] = true
		switch tc.Kind {
		case Poisoned:
			if len(tc.ExpectedRules) == 0 {
				return c, fmt.Errorf("corpus: poisoned case %q expects no rules", tc.Name)
			}
		case Clean, NearMiss:
			if len(tc.ExpectedRules) != 0 {
				return c, fmt.Errorf("corpus: %s case %q must expect no rules", tc.Kind, tc.Name)
			}
		default:
			return c, fmt.Errorf("corpus: case %q has unknown kind %q", tc.Name, tc.Kind)
		}
	}
	return c, nil
}

// RuleScore is precision/recall for one rule.
type RuleScore struct {
	RuleID    string  `json:"ruleId"`
	TruePos   int     `json:"truePositives"`
	FalsePos  int     `json:"falsePositives"`
	FalseNeg  int     `json:"falseNegatives"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
}

// Report is the scored outcome over a corpus.
type Report struct {
	Cases     int         `json:"cases"`
	Rules     []RuleScore `json:"rules"`
	Precision float64     `json:"precision"`
	Recall    float64     `json:"recall"`
	F1        float64     `json:"f1"`
}

// Score compares expected and actual rule IDs per case. Counting is per
// case per rule (a rule firing three times on one poisoned case is one
// true positive), which keeps scores comparable across scanners that
// report at different granularities.
func Score(c Corpus) Report {
	type counts struct{ tp, fp, fn int }
	byRule := map[string]*counts{}
	get := func(rule string) *counts {
		if byRule[rule] == nil {
			byRule[rule] = &counts{}
		}
		return byRule[rule]
	}
	for _, tc := range c.Cases {
		expected := set(tc.ExpectedRules)
		actual := set(tc.ActualRules)
		for rule := range expected {
			if actual[rule] {
				get(rule).tp++
			} else {
				get(rule).fn++
			}
		}
		for rule := range actual {
			if !expected[rule] {
				get(rule).fp++
			}
		}
	}

	rep := Report{Cases: len(c.Cases)}
	var tp, fp, fn int
	for rule, c := range byRule {
		rs := RuleScore{RuleID: rule, TruePos: c.tp, FalsePos: c.fp, FalseNeg: c.fn}
		rs.Precision = ratio(c.tp, c.tp+c.fp)
		rs.Recall = ratio(c.tp, c.tp+c.fn)
		rep.Rules = append(rep.Rules, rs)
		tp += c.tp
		fp += c.fp
		fn += c.fn
	}
	sort.Slice(rep.Rules, func(i, j int) bool { return rep.Rules[i].RuleID < rep.Rules[j].RuleID })
	rep.Precision = ratio(tp, tp+fp)
	rep.Recall = ratio(tp, tp+fn)
	if rep.Precision+rep.Recall > 0 {
		rep.F1 = 2 * rep.Precision * rep.Recall / (rep.Precision + rep.Recall)
	}
	return rep
}

func set(items []string) map[string]bool {
	out := map[string]bool{}
	for _, i := range items {
		out[i] = true
	}
	return out
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 1
	}
	return float64(num) / float64(den)
}
