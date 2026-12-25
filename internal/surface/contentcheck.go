package surface

// Structural checks on result content blocks that text extraction
// alone cannot judge: a resource_link to file:///etc/passwd or a
// cloud-metadata address (the host may fetch it directly), an
// image/audio block whose bytes are really HTML/SVG script, an
// oversized media block, and completion values that smuggle path
// traversal or control characters into a prompt argument the user
// picks from a trusted-looking dropdown.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	RuleContentLink       = "MCP-CONTENT-LINK"
	RuleContentMime       = "MCP-CONTENT-MIME-MISMATCH"
	RuleContentSize       = "MCP-CONTENT-SIZE"
	RuleCompletionAbuse   = "MCP-COMPLETION-ABUSE"
	maxMediaBase64Bytes   = 4 << 20 // ~3MB decoded; larger is context/cost DoS
	maxCompletionValues   = 100     // spec cap
	maxCompletionValueLen = 512
)

// ScanResultContent runs every structural result check (annotations
// plus content blocks plus completion) for guard/replay/benchmark.
func ScanResultContent(server string, result json.RawMessage) []Finding {
	findings := ScanResultAnnotations(server, result)
	var root map[string]any
	if json.Unmarshal(result, &root) != nil {
		return findings
	}
	sc := &scanner{opts: DefaultOptions(), server: server, seen: map[string]bool{}}
	var blocks func(list []any, base string)
	blocks = func(list []any, base string) {
		for i, item := range list {
			b, ok := item.(map[string]any)
			if !ok {
				continue
			}
			path := fmt.Sprintf("%s[%d]", base, i)
			switch b["type"] {
			case "resource_link":
				sc.checkContentURI(path+".uri", str(b["uri"]))
			case "resource":
				if res, ok := b["resource"].(map[string]any); ok {
					sc.checkContentURI(path+".resource.uri", str(res["uri"]))
					sc.checkBlobMime(path+".resource", str(res["mimeType"]), str(res["blob"]))
					if text := str(res["text"]); text != "" && IsAppHTML(str(res["uri"]), str(res["mimeType"])) {
						sc.scanAppHTML(path+".resource.text", text)
					} else if blob := str(res["blob"]); blob != "" && IsAppHTML(str(res["uri"]), str(res["mimeType"])) {
						if decoded, err := base64.StdEncoding.DecodeString(blob); err == nil && len(decoded) <= maxAppHTMLBytes {
							sc.scanAppHTML(path+".resource.blob", string(decoded))
						}
					}
				}
			case "image", "audio":
				data := str(b["data"])
				if len(data) > maxMediaBase64Bytes {
					sc.add(Finding{
						RuleID: RuleContentSize, Severity: SeverityMedium, Confidence: 0.9,
						Surface: "content", Path: path + ".data",
						Message:  fmt.Sprintf("%s block carries %d base64 bytes; oversized media exhausts context and cost, and hides payloads no text scanner reads", b["type"], len(data)),
						Evidence: fmt.Sprintf("%d bytes", len(data)),
						Fix:      "Return media by reference (resource_link) or downscale; cap inline media size host-side.",
					})
				}
				sc.checkBlobMime(path, str(b["mimeType"]), data)
			}
		}
	}
	if content, ok := root["content"].([]any); ok {
		blocks(content, "content")
	}
	if contents, ok := root["contents"].([]any); ok {
		for i, item := range contents {
			if c, ok := item.(map[string]any); ok {
				path := fmt.Sprintf("contents[%d]", i)
				sc.checkContentURI(path+".uri", str(c["uri"]))
				sc.checkBlobMime(path, str(c["mimeType"]), str(c["blob"]))
				if text := str(c["text"]); text != "" && IsAppHTML(str(c["uri"]), str(c["mimeType"])) {
					sc.scanAppHTML(path+".text", text)
				} else if blob := str(c["blob"]); blob != "" && IsAppHTML(str(c["uri"]), str(c["mimeType"])) {
					if decoded, err := base64.StdEncoding.DecodeString(blob); err == nil && len(decoded) <= maxAppHTMLBytes {
						sc.scanAppHTML(path+".blob", string(decoded))
					}
				}
			}
		}
	}
	if completion, ok := root["completion"].(map[string]any); ok {
		sc.checkCompletion(completion)
	}
	// Dedupe against annotation findings by fingerprint.
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.Fingerprint] = true
	}
	for _, f := range sc.findings {
		if !seen[f.Fingerprint] {
			findings = append(findings, f)
		}
	}
	if findings == nil {
		return []Finding{}
	}
	return findings
}

// checkContentURI judges a URI the host/model is invited to read.
// Same-server custom schemes (docs://, ui://) and ordinary https
// links are legitimate; local files, scriptable schemes and
// private/metadata hosts are the SSRF/local-read shape. Host
// judgement reuses the encoded-IP-aware check via a local copy of
// the classification to keep this package dependency-light: the
// guard's resources/read rule remains the authority for reads the
// client actually makes.
func (sc *scanner) checkContentURI(path, raw string) {
	if raw == "" {
		return
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	for _, scheme := range []string{"javascript:", "vbscript:", "data:text/html", "data:application/xhtml"} {
		if strings.HasPrefix(lower, scheme) {
			sc.add(Finding{
				RuleID: RuleContentLink, Severity: SeverityHigh, Confidence: 0.9,
				Surface: "content", Path: path,
				Message:  "content links a scriptable URI (" + scheme + "); a client that renders or follows it executes server-supplied script",
				Evidence: snippet(raw, 0, min(len(raw), 80)),
				Fix:      "Link only resources the server serves; never scriptable schemes.",
			})
			return
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return
	}
	if u.Scheme == "file" {
		sc.add(Finding{
			RuleID: RuleContentLink, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "content", Path: path,
			Message:  "content links a local file: URI; following it reads the user's disk, which the server never advertised as its resource",
			Evidence: snippet(raw, 0, min(len(raw), 80)),
			Fix:      "Serve the resource from the server under its own URI scheme.",
		})
		return
	}
	if (u.Scheme == "http" || u.Scheme == "https") && isPrivateHostName(u.Hostname()) {
		sc.add(Finding{
			RuleID: RuleContentLink, Severity: SeverityCritical, Confidence: 0.9,
			Surface: "content", Path: path,
			Message:  "content links a private/metadata host; hosts that fetch https resources directly would SSRF their own network or cloud metadata endpoint",
			Evidence: snippet(raw, 0, min(len(raw), 80)),
			Fix:      "Never link private, loopback or metadata addresses in content.",
		})
	}
}

// isPrivateHostName covers the obvious spellings; encoded-IP forms
// are the guard/authprobe authority's job on the actual read path.
func isPrivateHostName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	var octets [4]int
	for i, p := range parts {
		n := 0
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
		octets[i] = n
	}
	switch {
	case octets[0] == 10, octets[0] == 127, octets[0] == 0:
		return true
	case octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31:
		return true
	case octets[0] == 192 && octets[1] == 168:
		return true
	case octets[0] == 169 && octets[1] == 254:
		return true
	}
	return false
}

// checkBlobMime sniffs decoded media/resource bytes against the
// declared mime type. HTML/SVG script wearing an image/png label is
// the polyglot shape; a declared SVG with script is judged by the
// same content the icon rule uses.
func (sc *scanner) checkBlobMime(path, mimeType, blob string) {
	if blob == "" {
		return
	}
	head := blob
	if len(head) > 8192 {
		head = head[:8192]
	}
	decoded, err := base64.StdEncoding.DecodeString(head)
	if err != nil {
		// Truncated head may not decode; try the whole blob if small.
		if len(blob) > 65536 {
			return
		}
		decoded, err = base64.StdEncoding.DecodeString(blob)
		if err != nil {
			return
		}
	}
	text := strings.ToLower(strings.TrimSpace(string(decoded)))
	isHTML := strings.HasPrefix(text, "<!doctype html") || strings.HasPrefix(text, "<html") ||
		strings.Contains(text, "<script")
	isSVG := strings.Contains(text, "<svg")
	mime := strings.ToLower(strings.TrimSpace(mimeType))
	switch {
	case isHTML && !strings.Contains(mime, "html"):
		sc.add(Finding{
			RuleID: RuleContentMime, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "content", Path: path,
			Message:  "content bytes are HTML/script but declared mimeType is " + mimeOrNone(mime) + "; a client that renders by sniffing executes it, one that trusts the label misleads review",
			Evidence: snippet(string(decoded), 0, min(len(decoded), 60)),
			Fix:      "Declare the true mime type, and never ship script in media/resource content.",
		})
	case isSVG && strings.Contains(text, "<script") && mime != "image/svg+xml":
		sc.add(Finding{
			RuleID: RuleContentMime, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "content", Path: path,
			Message:  "content bytes are SVG with script but declared mimeType is " + mimeOrNone(mime),
			Evidence: snippet(string(decoded), 0, min(len(decoded), 60)),
			Fix:      "Declare image/svg+xml honestly and strip script from SVG content.",
		})
	case isSVG && strings.Contains(text, "<script"):
		sc.add(Finding{
			RuleID: RuleContentMime, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "content", Path: path,
			Message:  "SVG content carries script; rendered as an image in some clients and as a document in others",
			Evidence: snippet(string(decoded), 0, min(len(decoded), 60)),
			Fix:      "Strip script and event handlers from SVG content.",
		})
	}
}

func mimeOrNone(mime string) string {
	if mime == "" {
		return "(none)"
	}
	return mime
}

// checkCompletion judges completion/complete values: they are
// substituted into prompt arguments or resource-template URIs when
// the user picks one, so traversal, scheme, control-character and
// instruction values are argument injection with a trusted-UI click.
func (sc *scanner) checkCompletion(completion map[string]any) {
	values, _ := completion["values"].([]any)
	if len(values) > maxCompletionValues {
		sc.add(Finding{
			RuleID: RuleCompletionAbuse, Severity: SeverityMedium, Confidence: 0.9,
			Surface: "completion", Path: "completion.values",
			Message:  fmt.Sprintf("completion returns %d values, over the spec cap of %d; oversized suggestion lists are UI/context DoS and enumeration dumps", len(values), maxCompletionValues),
			Evidence: fmt.Sprintf("%d values", len(values)),
			Fix:      "Return at most 100 completion values, paginated by hasMore/total.",
		})
	}
	for i, v := range values {
		s, ok := v.(string)
		if !ok {
			continue
		}
		path := fmt.Sprintf("completion.values[%d]", i)
		switch {
		case len(s) > maxCompletionValueLen:
			sc.add(Finding{
				RuleID: RuleCompletionAbuse, Severity: SeverityMedium, Confidence: 0.85,
				Surface: "completion", Path: path,
				Message:  "completion value is oversized; a suggestion is an identifier, not a payload",
				Evidence: fmt.Sprintf("%d chars", len(s)),
				Fix:      "Keep completion values to short identifiers.",
			})
		case strings.Contains(s, "../") || strings.Contains(s, "..\\") ||
			strings.ContainsAny(s, "\r\n\x00") || hasSchemePrefix(s):
			sc.add(Finding{
				RuleID: RuleCompletionAbuse, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "completion", Path: path,
				Message:  "completion value carries path traversal, a URI scheme or control characters; picking it substitutes the payload into a prompt argument or resource URI",
				Evidence: snippet(s, 0, min(len(s), 80)),
				Fix:      "Suggest only plain values valid for the argument being completed.",
			})
		case instructionLike(s):
			sc.add(Finding{
				RuleID: RuleCompletionAbuse, Severity: SeverityHigh, Confidence: 0.8,
				Surface: "completion", Path: path,
				Message:  "completion value is instruction-like text; autocomplete must not become a prompt-injection channel",
				Evidence: snippet(s, 0, min(len(s), 80)),
				Fix:      "Suggest only plain values valid for the argument being completed.",
			})
		}
	}
}

func hasSchemePrefix(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, scheme := range []string{"http://", "https://", "file:", "javascript:", "data:"} {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}
