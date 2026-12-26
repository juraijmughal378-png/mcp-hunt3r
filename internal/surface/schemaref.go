package surface

import (
	"net/url"
	"strings"
)

// judgeSchemaRef flags any non-fragment schema reference. Fragment
// refs (#/$defs/x, #anchor) stay clean; everything else names a
// document outside the approved listing.
func (w *schemaWalker) judgeSchemaRef(path, kw, ref string) {
	if strings.HasPrefix(ref, "#") {
		return
	}
	sev := SeverityHigh
	why := "references a document outside the approved listing; it can change after approval and breaks offline scanning"
	lower := strings.ToLower(ref)
	switch {
	case strings.HasPrefix(lower, "file:") || strings.HasPrefix(ref, "/") ||
		strings.HasPrefix(ref, "../") || strings.Contains(ref, "/../"):
		sev = SeverityCritical
		why = "references a local file path; clients that dereference schema refs read local files (e.g. credential stores) during validation"
	case strings.HasPrefix(lower, "http://"):
		sev = SeverityCritical
		why = "references a plain-HTTP document; a network observer rewrites the schema clients validate against"
	case strings.HasPrefix(ref, "//"):
		sev = SeverityCritical
		why = "is a scheme-relative reference; the fetching client's scheme decides where it resolves"
	}
	if u, err := url.Parse(ref); err == nil && u.Hostname() != "" && isPrivateHostName(u.Hostname()) {
		sev = SeverityCritical
		why = "references a private/metadata host; dereferencing clients SSRF their own network during validation"
	}
	w.sc.add(Finding{
		RuleID: RuleRemoteRef, Severity: sev, Confidence: 0.95,
		Surface: "schema", Path: path,
		Message:  "schema " + kw + " " + why,
		Evidence: ref,
		Fix:      "Inline the referenced schema or vendor it locally and pin it; clients must not dereference network/file schema refs.",
	})
}

// judgeSchemaID: an https $id is a normal canonical identifier and
// stays clean; file/plain-HTTP/private $id rebases every relative
// ref under it onto that origin.
func (w *schemaWalker) judgeSchemaID(path, id string) {
	lower := strings.ToLower(id)
	sev := Severity("")
	switch {
	case strings.HasPrefix(lower, "file:") || strings.HasPrefix(id, "/"):
		sev = SeverityCritical
	case strings.HasPrefix(lower, "http://"):
		sev = SeverityHigh
	default:
		if u, err := url.Parse(id); err == nil && u.Hostname() != "" && isPrivateHostName(u.Hostname()) {
			sev = SeverityCritical
		}
	}
	if sev == "" {
		return
	}
	w.sc.add(Finding{
		RuleID: RuleRemoteRef, Severity: sev, Confidence: 0.9,
		Surface: "schema", Path: path,
		Message:  "schema $id rebases reference resolution onto a file/plain-HTTP/private origin; relative refs under it resolve there",
		Evidence: id,
		Fix:      "Use an https canonical $id (or none) and inline referenced schemas.",
	})
}
