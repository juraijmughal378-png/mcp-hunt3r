package surface

import "testing"

func TestRedosReason(t *testing.T) {
	bad := []string{
		`^(a+)+$`, `^(\w+\s?)*$`, `^([a-z]+)*$`, `^(a|aa)+$`, `^(a|a)*$`,
		`^(.|a)+$`, `^(.*)*$`, `^(\d+\.?)+$`, `a*a*b`, `.*.*x`, `\w+\w+`,
		`^([a-zA-Z]+)*$`, `^(foo|foobar)+$`, `^((a)+)+$`, `^((a+))+$`, `^(a+)*b$`, `^(a|ab)*$`,
	}
	for _, p := range bad {
		if redosReason(p) == "" {
			t.Errorf("bad pattern not flagged: %s", p)
		}
	}
	good := []string{
		`^[a-z0-9_-]+$`, `^(\d{4})-(\d{2})-(\d{2})$`, `^(foo|bar|baz)$`,
		`^\S+@\S+\.\S+$`, `^([a-z]+,)*[a-z]+$`, `^(ab|cd)+$`,
		`^[0-9a-f]{8}-[0-9a-f]{4}$`, `^\d+(\.\d+)?$`, `^(https?://)?[\w.-]+$`,
		`^a{2,4}$`, `^(?:[A-Z][a-z]+ )+$`, ``, `plain`, `^[^@\s]+@[^@\s]+$`, `^(a+b)+$`,
	}
	for _, p := range good {
		if r := redosReason(p); r != "" {
			t.Errorf("good pattern flagged (%s): %s", r, p)
		}
	}
}

func TestSchemaPatternScan(t *testing.T) {
	surf := ServerSurface{Server: "s", Tools: []Tool{{
		Name:         "lookup",
		InputSchema:  []byte(`{"type":"object","properties":{"q":{"type":"string","pattern":"^(a+)+$"}}}`),
		OutputSchema: []byte(`{"type":"object","properties":{"r":{"type":"string","pattern":{"$data":"1/pattern"}}}}`),
	}}}
	res := Scan(surf, DefaultOptions())
	n := 0
	for _, f := range res.Findings {
		if f.RuleID == RuleSchemaReDoS {
			n++
		}
	}
	if n != 2 {
		t.Errorf("got %d ReDoS findings, want 2: %+v", n, res.Findings)
	}
}

func FuzzRedosReason(f *testing.F) {
	f.Add(`^(a+)+$`)
	f.Add(`^[a-z]+$`)
	f.Add(`(((((a`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 8192 {
			return
		}
		_ = redosReason(s)
	})
}
