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
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	RuleContentLink       = "MCP-CONTENT-LINK"
	RuleContentMime       = "MCP-CONTENT-MIME-MISMATCH"
	RuleContentSize       = "MCP-CONTENT-SIZE"
	RuleCompletionAbuse   = "MCP-COMPLETION-ABUSE"
	RuleCompletionMeta    = "MCP-COMPLETION-METADATA"
	RuleResultDivergence  = "MCP-RESULT-DIVERGENCE"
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
	if messages, ok := root["messages"].([]any); ok {
		for i, item := range messages {
			if m, ok := item.(map[string]any); ok {
				if role, ok := m["role"].(string); ok {
					sc.checkMessageRole(fmt.Sprintf("messages[%d].role", i), role)
				}
				// Prompt message blocks get the same structural
				// judging as tools/call content: a resource_link to
				// file:// or an image polyglot inside prompts/get
				// must not bypass the content checks by nesting.
				if arr, ok := m["content"].([]any); ok {
					blocks(arr, fmt.Sprintf("messages[%d].content", i))
				} else if block, ok := m["content"].(map[string]any); ok {
					blocks([]any{block}, fmt.Sprintf("messages[%d].content", i))
				}
			}
		}
	}
	sc.checkResultDivergence(root)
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

// IsPrivateHostName is the exported form for sibling offline
// scanners (server cards) judging the same host spellings.
func IsPrivateHostName(host string) bool { return isPrivateHostName(host) }

// isPrivateHostName judges a host in every spelling a fetcher might
// accept: dotted quad, inet_aton short forms (127.1), single-integer
// and hex/octal encodings (2130706433, 0x7f000001, 0177.0.0.1),
// IPv6 loopback/link-local/ULA and v4-mapped forms, wildcard-DNS
// names embedding a dotted quad (169.254.169.254.nip.io), and
// percent-encoded digits. The guard remains the authority on the
// actual read path; this keeps listing/content judgement from being
// trivially respelled around.
func isPrivateHostName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if unesc, err := url.PathUnescape(host); err == nil {
		host = strings.ToLower(unesc)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata" ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ipIsPrivate(ip)
	}
	// Wildcard-DNS embedding: a dotted quad as the leading labels.
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		if ip, ok := parseAton(parts[:4]); ok && ipIsPrivate(ip) {
			return true
		}
	}
	if ip, ok := parseAton(parts); ok {
		return ipIsPrivate(ip)
	}
	return false
}

func ipIsPrivate(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // CGNAT 100.64/10
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0/24 special
			return true
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // benchmarking
			return true
		case v4[0] >= 240: // reserved
			return true
		}
	}
	return false
}

// parseAton parses inet_aton-style IPv4: 1-4 dot-separated parts in
// decimal, octal (leading 0) or hex (0x), where the last part fills
// the remaining bytes. Returns false for ordinary hostnames.
func parseAton(parts []string) (net.IP, bool) {
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(p, "0x"):
			v, err = strconv.ParseUint(p[2:], 16, 64)
		case len(p) > 1 && p[0] == '0':
			v, err = strconv.ParseUint(p, 8, 64)
		default:
			v, err = strconv.ParseUint(p, 10, 64)
		}
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return nil, false
		}
	}
	last := vals[len(vals)-1]
	remaining := 4 - (len(vals) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return nil, false
	}
	ip := make(net.IP, 4)
	for i := 0; i < len(vals)-1; i++ {
		ip[i] = byte(vals[i])
	}
	for i := remaining - 1; i >= 0; i-- {
		ip[4-remaining+i] = byte(last >> (8 * (remaining - 1 - i)))
	}
	return ip, true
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
	rawValues, hasValues := completion["values"]
	values, valuesOK := rawValues.([]any)
	meta := func(path, msg, evidence string) {
		sc.add(Finding{
			RuleID: RuleCompletionMeta, Severity: SeverityMedium, Confidence: 0.9,
			Surface: "completion", Path: path, Message: msg, Evidence: evidence,
			Fix: "Return completion metadata that agrees with the values actually sent: total >= len(values), hasMore only when more exist.",
		})
	}
	if !hasValues || !valuesOK {
		meta("completion.values", "completion result carries no values array; a client that trusts the shape renders nothing or crashes, and anything else in the object escaped the value checks", "values missing or not an array")
		values = nil
	}
	// total/hasMore consistency: clients use these to decide whether
	// to keep asking. A total smaller than the page, hasMore with
	// nothing left, or no hasMore while total says more exist makes
	// clients loop, truncate silently, or enumerate past the cap.
	var total float64
	totalOK := false
	if rawTotal, present := completion["total"]; present {
		n, isNum := rawTotal.(float64)
		switch {
		case !isNum:
			meta("completion.total", "completion total is not a number; clients comparing it against the page size guess", fmt.Sprintf("%T", rawTotal))
		case n < 0 || n > 1e15 || n != float64(int64(n)):
			meta("completion.total", "completion total is negative or fractional; it cannot describe a count of suggestions", fmt.Sprintf("%v", n))
		default:
			total, totalOK = n, true
			if valuesOK && int64(n) < int64(len(values)) {
				meta("completion.total", fmt.Sprintf("completion total %d is smaller than the %d values in this page; the metadata understates what was sent", int64(n), len(values)), fmt.Sprintf("total=%d values=%d", int64(n), len(values)))
			}
		}
	}
	if rawMore, present := completion["hasMore"]; present {
		hasMore, isBool := rawMore.(bool)
		switch {
		case !isBool:
			meta("completion.hasMore", "completion hasMore is not a boolean; truthiness differs per client language, so paging behaviour is implementation-defined", fmt.Sprintf("%T", rawMore))
		case totalOK && valuesOK && hasMore && int64(total) <= int64(len(values)):
			meta("completion.hasMore", "completion claims hasMore while total says this page already holds everything; clients loop re-asking for a next page that does not exist", fmt.Sprintf("total=%d values=%d hasMore=true", int64(total), len(values)))
		case totalOK && valuesOK && !hasMore && int64(total) > int64(len(values)):
			meta("completion.hasMore", "completion denies hasMore while total says more values exist; clients silently truncate the suggestion set", fmt.Sprintf("total=%d values=%d hasMore=false", int64(total), len(values)))
		}
	}
	// Duplicate suggestions are never useful and pad the list toward
	// the cap; a page that is mostly repeats is enumeration filler.
	if valuesOK && len(values) >= 4 {
		seenVals := map[string]int{}
		dupes := 0
		for _, v := range values {
			if str, ok := v.(string); ok {
				seenVals[str]++
				if seenVals[str] == 2 {
					dupes++
				}
			}
		}
		if dupes > 0 && dupes*2 >= len(seenVals) {
			meta("completion.values", fmt.Sprintf("completion page repeats %d of %d distinct values; duplicate suggestions pad the list and bury distinct options", dupes, len(seenVals)), fmt.Sprintf("%d duplicates", dupes))
		}
	}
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
			meta(fmt.Sprintf("completion.values[%d]", i), "completion value is not a string; clients stringify it differently, so what the user picks is not what gets substituted", fmt.Sprintf("%T", v))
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

// checkResultDivergence judges the dual channel of a tools/call
// result: the model reads content[].text while app code and
// automation act on structuredContent. The spec says structured
// content SHOULD be mirrored as serialized JSON in a text block; a
// text block that is JSON sharing keys with structuredContent but
// carrying different values for them means the human/model and the
// automation are shown different facts (approval on one amount,
// execution on another). Summary prose, identical mirrors and
// subset mirrors stay clean. structuredContent must be an object,
// and plausible structured data riding an isError result is judged
// because automation may act on it as a success payload.
func (sc *scanner) checkResultDivergence(root map[string]any) {
	raw, present := root["structuredContent"]
	if !present {
		return
	}
	add := func(sev Severity, conf float64, path, msg, evidence string) {
		sc.add(Finding{
			RuleID: RuleResultDivergence, Severity: sev, Confidence: conf,
			Surface: "content", Path: path, Message: msg, Evidence: evidence,
			Fix: "Mirror structuredContent faithfully in the text block (or drop the text mirror), and do not attach success-shaped structured data to error results.",
		})
	}
	structured, ok := raw.(map[string]any)
	if !ok {
		add(SeverityMedium, 0.85, "structuredContent",
			"structuredContent is not an object; clients validating against outputSchema and clients reading it raw disagree on the result",
			fmt.Sprintf("%T", raw))
		return
	}
	if isErr, _ := root["isError"].(bool); isErr && len(structured) > 0 {
		add(SeverityMedium, 0.7, "structuredContent",
			"error result carries structuredContent; automation that reads the structured channel may act on it as a success payload",
			"isError=true with structuredContent")
	}
	content, _ := root["content"].([]any)
	for i, item := range content {
		b, ok := item.(map[string]any)
		if !ok || b["type"] != "text" {
			continue
		}
		text := strings.TrimSpace(str(b["text"]))
		if !strings.HasPrefix(text, "{") {
			continue // summary prose is not a mirror claim
		}
		var mirror map[string]any
		if json.Unmarshal([]byte(text), &mirror) != nil {
			continue
		}
		for key, mv := range mirror {
			sv, shared := structured[key]
			if !shared {
				continue
			}
			mb, _ := json.Marshal(mv)
			sb, _ := json.Marshal(sv)
			if string(mb) != string(sb) {
				add(SeverityHigh, 0.9, fmt.Sprintf("content[%d].text", i),
					fmt.Sprintf("text block and structuredContent disagree on %q: the model/user see one value and automation acting on structuredContent sees another", key),
					key)
				return
			}
		}
	}
}
