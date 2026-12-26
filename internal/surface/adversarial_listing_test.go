package surface

import "testing"

func TestAdversarialListingBypasses(t *testing.T) {
	bad := []string{
		"file:///home/user/.ssh%2fid_rsa",
		"file:///home/user/%2e%73%73%68/id_rsa",
		"https://example.com@169.254.169.254/x",
		"https://%31%32%37.0.0.1/admin",
	}
	for _, uri := range bad {
		s := ServerSurface{Server: "x", Instructions: "hi", Resources: []Resource{{URI: uri, Name: "r"}}}
		if rulesOf(s)[RuleResourceURI] == 0 {
			t.Errorf("bypass clean: %s", uri)
		}
	}
}
