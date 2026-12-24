package guard

import (
	"path/filepath"
	"strings"
)

// RuleRootsCreep flags roots/list grants wider than declared paths.
const RuleRootsCreep = "MCP-ROOTS-CREEP"

// CheckRoots compares filesystem roots a server requests at runtime
// against the paths declared in its config. A requested root that is
// not inside any declared path is scope creep: the server gains
// filesystem reach the operator never approved. Root URIs may be
// file:// URIs or plain paths.
func CheckRoots(declared, requested []string) []Finding {
	var out []Finding
	clean := func(p string) string {
		p = strings.TrimPrefix(p, "file://")
		return filepath.Clean(p)
	}
	var decl []string
	for _, d := range declared {
		decl = append(decl, clean(d))
	}
	for _, r := range requested {
		rc := clean(r)
		inside := false
		for _, d := range decl {
			if rc == d || strings.HasPrefix(rc, d+string(filepath.Separator)) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, makeFinding(Finding{
				RuleID: RuleRootsCreep, Severity: "high", Confidence: 0.95,
				Surface: "guard", Path: rc,
				Message:  "server requested a filesystem root outside its declared paths",
				Evidence: rc,
				Fix:      "Restrict roots to the declared directories or update the config after review.",
			}))
		}
	}
	sortFindings(out)
	return out
}
