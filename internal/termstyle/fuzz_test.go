package termstyle

import "testing"

// Clean must be idempotent and its output must never contain a
// control, bidi or zero-width rune, whatever hostile input arrives.
func FuzzClean(f *testing.F) {
	for _, seed := range []string{"", "plain", "\x1b[31mred", "a\u202eb", "x\x00y", "café"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Clean(s)
		if Clean(got) != got {
			t.Fatalf("not idempotent: %q -> %q", s, got)
		}
		for _, r := range got {
			if cleanRune(r) != r {
				t.Fatalf("Clean left forbidden rune %U in %q", r, got)
			}
		}
		lines := CleanLines(s)
		if CleanLines(lines) != lines {
			t.Fatalf("CleanLines not idempotent: %q", s)
		}
		for _, r := range lines {
			if r != '\n' && r != '\t' && cleanRune(r) != r {
				t.Fatalf("CleanLines left forbidden rune %U", r)
			}
		}
	})
}
