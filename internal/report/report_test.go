package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rules"
)

func TestExitCodesAndEscaping(t *testing.T) {
	clean := New([]string{"a"}, nil)
	if clean.ExitCode() != 0 || !strings.Contains(clean.HTML(), "clean") {
		t.Fatal("clean report wrong")
	}
	r := New([]string{"a"}, []rules.Finding{{Rule: "X", Severity: rules.Critical, Title: "<script>", Evidence: "e", Fix: "f"}})
	if r.ExitCode() != 2 {
		t.Fatal("critical must exit 2")
	}
	if strings.Contains(r.HTML(), "<script>") {
		t.Fatal("HTML not escaped")
	}
	if data, err := r.JSON(); err != nil || !strings.Contains(string(data), `"CRITICAL": 1`) {
		t.Fatalf("json wrong: %v %s", err, data)
	}
}
