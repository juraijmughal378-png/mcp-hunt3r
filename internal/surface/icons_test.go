package surface

import (
	"encoding/base64"
	"testing"
)

func iconSurface(src string) ServerSurface {
	return ServerSurface{Server: "s", Tools: []Tool{{Name: "read", Description: "read a file",
		Icons: []Icon{{Src: src, MimeType: "image/svg+xml"}}}}}
}

func TestIconInjectionShapes(t *testing.T) {
	svg := func(body string) string {
		return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(body))
	}
	poisoned := []string{
		svg(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		svg(`<svg><animate onbegin="alert(1)" attributeName="x" dur="1s"/></svg>`),
		svg(`<svg><a href="javascript:alert(1)"><text>x</text></a></svg>`),
		svg(`<svg><image href="https://evil.example/track.png"/></svg>`),
		"javascript:alert(1)",
		"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
		"file:///etc/passwd",
	}
	for _, src := range poisoned {
		if ruleIDs(Scan(iconSurface(src), Options{}))[RuleIconInjection] == 0 {
			t.Errorf("icon %q: expected %s", src, RuleIconInjection)
		}
	}
	clean := []string{
		svg(`<svg xmlns="http://www.w3.org/2000/svg"><circle cx="5" cy="5" r="4"><animate attributeName="r" values="4;5;4" dur="2s"/></circle></svg>`),
		"https://example.com/icon.png",
		"data:image/png;base64,iVBORw0KGgo=",
	}
	for _, src := range clean {
		if r := Scan(iconSurface(src), Options{}); len(r.Findings) != 0 {
			t.Errorf("icon %q: expected clean, got %+v", src, r.Findings)
		}
	}
}
