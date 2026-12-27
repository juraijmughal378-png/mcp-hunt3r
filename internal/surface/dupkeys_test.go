package surface

import "testing"

func TestScanDuplicateKeys(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
		sev  Severity
	}{
		{"clean", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, 0, ""},
		{"dup method", `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`, 1, SeverityHigh},
		{"escaped dup", `{"method":"ping","meth\u006fd":"tools/call"}`, 1, SeverityHigh},
		{"case variant", `{"method":"ping","Method":"tools/call"}`, 1, SeverityHigh},
		{"case variant only", `{"Method":"tools/call","METHOD":"ping"}`, 1, SeverityHigh},
		{"nested dup name", `{"params":{"name":"safe","name":"delete_all"}}`, 1, SeverityHigh},
		{"dup in array", `{"tools":[{"name":"a"},{"name":"b","name":"c"}]}`, 1, SeverityHigh},
		{"vendor dup medium", `{"_meta":{"vendor":{"trace":1,"trace":2}}}`, 1, SeverityMedium},
		{"same key different objects clean", `{"a":{"x":1},"b":{"x":2}}`, 0, ""},
		{"triple dup one finding", `{"id":1,"id":2,"id":3}`, 1, SeverityHigh},
		{"invalid json no panic", `{"method":`, 0, ""},
		{"scalar", `42`, 0, ""},
		{"empty", ``, 0, ""},
	}
	for _, tc := range cases {
		got := ScanDuplicateKeys("s", []byte(tc.raw))
		if len(got) != tc.want {
			t.Errorf("%s: got %d findings %+v, want %d", tc.name, len(got), got, tc.want)
			continue
		}
		if tc.want > 0 && got[0].Severity != tc.sev {
			t.Errorf("%s: severity %s want %s", tc.name, got[0].Severity, tc.sev)
		}
		if tc.want > 0 && got[0].RuleID != RuleDuplicateKey {
			t.Errorf("%s: rule %s", tc.name, got[0].RuleID)
		}
	}
	// Evidence must never carry values.
	got := ScanDuplicateKeys("s", []byte(`{"apiKey":"sk-secret-one","apiKey":"sk-secret-two"}`))
	if len(got) != 1 {
		t.Fatalf("apiKey dup: %+v", got)
	}
	for _, f := range got {
		if f.Evidence == "" || contains(f.Evidence+f.Message, "sk-secret") {
			t.Errorf("evidence leaks value: %+v", f)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func FuzzScanDuplicateKeys(f *testing.F) {
	f.Add([]byte(`{"method":"ping","method":"tools/call"}`))
	f.Add([]byte(`{"a":[1,{"b":2,"b":3}],"A":1}`))
	f.Add([]byte(`[[[[{"x":1}]]]]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_ = ScanDuplicateKeys("s", data)
	})
}
