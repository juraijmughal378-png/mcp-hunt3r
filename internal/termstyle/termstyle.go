// Package termstyle holds the shared terminal-output rules for every
// MCP-HUNT3R command surface: bold/colour severity styling on a live
// terminal (matching the HTML report palette), plain output when
// piped or NO_COLOR is set, and stripping of terminal-escape /
// bidi / zero-width characters from attacker-controlled text so a
// hostile server name or evidence string cannot spoof the terminal.
package termstyle

import "strings"

// Clean strips characters that must never reach a terminal or log
// from attacker-controlled text (server/tool names, evidence, paths):
// C0/C1 controls (including ESC, so no ANSI/OSC sequences), DEL,
// bidi overrides/isolates and zero-width characters. Printable text,
// including non-ASCII, is kept.
func Clean(s string) string { return strings.Map(cleanRune, s) }

// CleanLines is Clean for multi-line text (e.g. a fix diff): newlines
// and tabs survive, every other control/bidi/zero-width char is stripped.
func CleanLines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		return cleanRune(r)
	}, s)
}

func cleanRune(r rune) rune {
	switch {
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return -1
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return -1 // bidi override / isolate
	case r == 0x200b || r == 0x200c || r == 0x200d || r == 0xfeff:
		return -1 // zero-width / BOM
	}
	return r
}

// Enabled decides whether styled terminal output is wanted.
// NO_COLOR (present with any value, per no-color.org) and
// CLICOLOR=0 / TERM=dumb disable; FORCE_COLOR / CLICOLOR_FORCE
// (non-"0") force on even when piped; otherwise colour only on a
// TTY, so CI logs and redirected output stay plain.
func Enabled(isTTY bool, getenv func(string) (string, bool)) bool {
	if _, ok := getenv("NO_COLOR"); ok {
		return false
	}
	for _, k := range []string{"FORCE_COLOR", "CLICOLOR_FORCE"} {
		if v, ok := getenv(k); ok && v != "0" && v != "" {
			return true
		}
	}
	if v, ok := getenv("CLICOLOR"); ok && v == "0" {
		return false
	}
	if v, _ := getenv("TERM"); v == "dumb" {
		return false
	}
	return isTTY
}

const (
	Reset  = "\x1b[0m"
	Bold   = "\x1b[1m"
	Green  = "\x1b[1;32m"
	Red    = "\x1b[1;31m"
	Orange = "\x1b[1;33m"
	Yellow = "\x1b[33m"
	Blue   = "\x1b[1;34m"
)

// Wrap styles s with code when styled is true, else returns s as-is.
func Wrap(styled bool, code, s string) string {
	if !styled {
		return s
	}
	return code + s + Reset
}

// SeverityCode returns the bold colour for a severity name in any
// case (critical/high/medium/low), matching the HTML palette.
func SeverityCode(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return Red
	case "high":
		return Orange
	case "medium":
		return Yellow
	}
	return Blue
}
