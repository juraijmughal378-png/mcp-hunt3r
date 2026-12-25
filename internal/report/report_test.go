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

func TestStyledStripsToPlainAndHostileEvidenceCleaned(t *testing.T) {
	r := New([]string{"a"}, []rules.Finding{{
		Rule: "X", Severity: rules.Critical,
		Title: "t\x1b[2J", Server: "s\u202eevil", Tool: "tool\x07",
		Evidence: "\x1b]8;;http://evil\x07click", Fix: "f",
	}})
	plain, styled := r.Text(), r.TextStyled()
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("plain text carries escapes: %q", plain)
	}
	strip := func(s string) string {
		for _, code := range []string{"\x1b[0m", "\x1b[1m", "\x1b[1;31m", "\x1b[1;32m"} {
			s = strings.ReplaceAll(s, code, "")
		}
		return s
	}
	if strip(styled) != plain {
		t.Fatalf("styled != plain modulo ANSI:\n%q\n%q", styled, plain)
	}
	if !strings.Contains(styled, "\x1b[1;31m[CRITICAL]\x1b[0m") {
		t.Fatalf("critical not bold red: %q", styled)
	}
	clean := New([]string{"a"}, nil)
	if !strings.Contains(clean.TextStyled(), "\x1b[1;32mNo findings.") {
		t.Fatal("clean result not green")
	}
}
