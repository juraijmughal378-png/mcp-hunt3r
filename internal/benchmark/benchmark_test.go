package benchmark

import (
	"os"
	"testing"
)

func TestSeedCorpusParses(t *testing.T) {
	data, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCorpus(data)
	if err != nil {
		t.Fatal(err)
	}
	// Corpus only grows: 7 seed cases at v1.0.0, 190 after the
	// 2026-12-24/25 growth sessions (surface/toxicflow, config/supplychain,
	// sourcescan/guard, authprobe/discovery, then client-capability
	// abuse). Assert a floor, not an exact count, so adding labelled
	// cases never breaks this test.
	if len(c.Cases) < 190 {
		t.Fatalf("expected at least 190 corpus cases, got %d", len(c.Cases))
	}
}

func TestScorePrecisionRecall(t *testing.T) {
	c := Corpus{Version: 1, Cases: []Case{
		{Name: "p1", Kind: Poisoned, ExpectedRules: []string{"A", "B"}, ActualRules: []string{"A", "C"}},
		{Name: "clean", Kind: Clean, ExpectedRules: nil, ActualRules: []string{"A"}},
		{Name: "near", Kind: NearMiss, ExpectedRules: nil, ActualRules: nil},
	}}
	rep := Score(c)
	// A: TP1 FP1 FN0; B: FN1; C: FP1. Totals TP1 FP2 FN1.
	if rep.Precision != 1.0/3.0 || rep.Recall != 0.5 {
		t.Fatalf("precision=%v recall=%v", rep.Precision, rep.Recall)
	}
	if len(rep.Rules) != 3 {
		t.Fatalf("expected 3 rule scores, got %+v", rep.Rules)
	}
}

func TestCorpusValidation(t *testing.T) {
	for _, bad := range []string{
		`{"version":1,"cases":[{"name":"x","kind":"poisoned","expectedRules":[]}]}`,
		`{"version":1,"cases":[{"name":"x","kind":"clean","expectedRules":["A"]}]}`,
		`{"version":1,"cases":[{"name":"x","kind":"weird","expectedRules":[]}]}`,
		`{"version":1,"cases":[{"name":"x","kind":"clean","expectedRules":[]},{"name":"x","kind":"clean","expectedRules":[]}]}`,
	} {
		if _, err := ParseCorpus([]byte(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}
