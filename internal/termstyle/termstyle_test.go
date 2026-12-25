package termstyle

import (
	"regexp"
	"strings"
	"testing"
)

func TestCleanStripsEscapesBidiZeroWidth(t *testing.T) {
	in := "a\x1b[31mred\x1b]8;;http://evil\x07link\u009b31m\u202eevil\u2066x\u200by\ufeffz\x00\x7f"
	got := Clean(in)
	if strings.ContainsAny(got, "\x1b\x07\x00\x7f") || strings.Contains(got, "\u202e") {
		t.Fatalf("not cleaned: %q", got)
	}
	if got != "a[31mred]8;;http://evillink31mevilxyz" {
		t.Fatalf("got %q", got)
	}
	// Printable non-ASCII survives.
	if Clean("café 🐉") != "café 🐉" {
		t.Fatal("printable unicode mangled")
	}
	if CleanLines("a\x1b[31m\nb\tc") != "a[31m\nb\tc" {
		t.Fatal("CleanLines must keep newline/tab only")
	}
}

func TestEnabledMatrix(t *testing.T) {
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	cases := []struct {
		tty  bool
		env  map[string]string
		want bool
	}{
		{true, nil, true},
		{false, nil, false}, // piped / CI: plain
		{true, map[string]string{"NO_COLOR": ""}, false},
		{true, map[string]string{"NO_COLOR": "1", "FORCE_COLOR": "1"}, false},
		{false, map[string]string{"FORCE_COLOR": "1"}, true},
		{false, map[string]string{"CLICOLOR_FORCE": "1"}, true},
		{false, map[string]string{"FORCE_COLOR": "0"}, false},
		{true, map[string]string{"CLICOLOR": "0"}, false},
		{true, map[string]string{"TERM": "dumb"}, false},
		{true, map[string]string{"TERM": "xterm-256color"}, true},
	}
	for i, c := range cases {
		if got := Enabled(c.tty, env(c.env)); got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestWrapAndSeverity(t *testing.T) {
	if Wrap(false, Red, "x") != "x" {
		t.Fatal("unstyled wrap must be identity")
	}
	styled := Wrap(true, SeverityCode("CRITICAL"), "[CRITICAL]")
	if ansiRE.ReplaceAllString(styled, "") != "[CRITICAL]" || !strings.Contains(styled, "\x1b[1;31m") {
		t.Fatalf("styled %q", styled)
	}
	if SeverityCode("high") == SeverityCode("low") {
		t.Fatal("severities must differ")
	}
}
