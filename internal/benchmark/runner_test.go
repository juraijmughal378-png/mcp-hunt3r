package benchmark

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRunSeedCorpus runs the analysers over the grown seed corpus
// (surface, toxic-flow, config/rules, supply-chain, sourcescan, guard and authprobe fixtures) and reports the score.
// Precision/recall are asserted perfect on our own labelled corpus;
// the honest external check is another scanner on the same cases.
func TestRunSeedCorpus(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	corpus, err := ParseCorpus(data)
	if err != nil {
		t.Fatal(err)
	}
	ran, err := Run(corpus, filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	rep := Score(ran)
	t.Logf("cases=%d precision=%.3f recall=%.3f f1=%.3f rules=%v",
		rep.Cases, rep.Precision, rep.Recall, rep.F1, rep.Rules)
	for _, tc := range ran.Cases {
		t.Logf("case %s expected=%v actual=%v", tc.Name, tc.ExpectedRules, tc.ActualRules)
	}
	if rep.Precision != 1 || rep.Recall != 1 {
		t.Fatalf("seed corpus must score perfectly, got precision=%.3f recall=%.3f", rep.Precision, rep.Recall)
	}
}
