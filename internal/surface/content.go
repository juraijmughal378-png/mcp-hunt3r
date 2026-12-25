package surface

// Model-visible text extraction from MCP result payloads.
//
// A tools/call result is not just content[].text: the spec's content
// blocks also carry embedded resources (resource.text / resource.blob),
// resource links (uri/name/title/description), and the result may add
// structuredContent and _meta. prompts/get returns messages[] whose
// content is a content block, and resources/read returns contents[]
// with text/blob. A scanner that only reads content[].text lets a
// hostile server put a benign text block first and the injection in an
// embedded resource the model still reads. ExtractResultTexts walks
// every model-visible string shape, bounded so a hostile payload
// cannot make the scanner allocate without limit.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const (
	maxExtractTexts     = 256
	maxExtractTextBytes = 256 << 10
	maxExtractDepth     = 12
)

// ExtractResultTexts returns the model-visible strings of one MCP
// result object (tools/call, prompts/get, resources/read, or a
// completion result). Binary image/audio data is not returned: it is
// not text the scanner can judge, and returning base64 would drown
// the real text in entropy noise. A base64 blob that decodes to
// printable UTF-8 IS returned, because clients hand decoded resource
// text to the model.
func ExtractResultTexts(result json.RawMessage) []string {
	var root any
	if json.Unmarshal(result, &root) != nil {
		return nil
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil
	}
	e := &extractor{}
	e.result(obj)
	return e.out
}

type extractor struct {
	out   []string
	bytes int
}

func (e *extractor) add(s string) {
	if s == "" || len(e.out) >= maxExtractTexts || e.bytes >= maxExtractTextBytes {
		return
	}
	if len(s) > maxExtractTextBytes-e.bytes {
		s = s[:maxExtractTextBytes-e.bytes]
	}
	e.out = append(e.out, s)
	e.bytes += len(s)
}

// result handles the top-level shapes: content[], structuredContent,
// messages[] (prompts/get), contents[] (resources/read), completion
// values, and _meta strings.
func (e *extractor) result(obj map[string]any) {
	if content, ok := obj["content"].([]any); ok {
		for _, block := range content {
			e.contentBlock(block)
		}
	}
	if sc, ok := obj["structuredContent"]; ok {
		e.strings(sc, 0)
	}
	if messages, ok := obj["messages"].([]any); ok {
		for _, m := range messages {
			if mm, ok := m.(map[string]any); ok {
				// PromptMessage content is a single block, but some
				// servers send an array; accept both.
				if arr, ok := mm["content"].([]any); ok {
					for _, block := range arr {
						e.contentBlock(block)
					}
				} else {
					e.contentBlock(mm["content"])
				}
			}
		}
	}
	if contents, ok := obj["contents"].([]any); ok {
		for _, c := range contents {
			e.resourceContents(c)
		}
	}
	if completion, ok := obj["completion"].(map[string]any); ok {
		if values, ok := completion["values"].([]any); ok {
			for _, v := range values {
				if s, ok := v.(string); ok {
					e.add(s)
				}
			}
		}
	}
	if meta, ok := obj["_meta"]; ok {
		e.strings(meta, 0)
	}
	// A bare resource-contents or content-block result (some servers
	// answer resources/read with the contents object directly).
	if _, hasText := obj["text"]; hasText {
		e.contentBlock(obj)
	}
}

// contentBlock handles one spec content block by type. Unknown types
// still contribute their text-ish fields: a client that renders a
// future block type must not become a blind spot.
func (e *extractor) contentBlock(block any) {
	b, ok := block.(map[string]any)
	if !ok {
		if s, ok := block.(string); ok {
			e.add(s)
		}
		return
	}
	switch b["type"] {
	case "text":
		e.add(str(b["text"]))
	case "resource":
		e.resourceContents(b["resource"])
	case "resource_link":
		// The link's name/description/uri are shown to the model and
		// steer whether it reads the target.
		e.add(str(b["name"]))
		e.add(str(b["title"]))
		e.add(str(b["description"]))
		e.add(str(b["uri"]))
	case "image", "audio":
		// Binary payloads are skipped; the mime type is not prose.
	default:
		e.add(str(b["text"]))
		e.add(str(b["name"]))
		e.add(str(b["title"]))
		e.add(str(b["description"]))
		if res, ok := b["resource"]; ok {
			e.resourceContents(res)
		}
	}
	if meta, ok := b["_meta"]; ok {
		e.strings(meta, 0)
	}
}

// resourceContents handles an embedded resource / resources/read
// contents entry: uri, mimeType, text, and base64 blob.
func (e *extractor) resourceContents(v any) {
	r, ok := v.(map[string]any)
	if !ok {
		return
	}
	e.add(str(r["uri"]))
	e.add(str(r["text"]))
	if blob := str(r["blob"]); blob != "" {
		if decoded, ok := decodeTextBlob(blob); ok {
			e.add(decoded)
		}
	}
	if meta, ok := r["_meta"]; ok {
		e.strings(meta, 0)
	}
}

// strings collects every string value (and object key: keys reach the
// model too) from structuredContent/_meta, depth- and count-bounded.
func (e *extractor) strings(v any, depth int) {
	if depth > maxExtractDepth || len(e.out) >= maxExtractTexts {
		return
	}
	switch t := v.(type) {
	case string:
		e.add(t)
	case []any:
		for _, item := range t {
			e.strings(item, depth+1)
		}
	case map[string]any:
		for k, item := range t {
			e.add(k)
			e.strings(item, depth+1)
		}
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// decodeTextBlob decodes a base64 blob only when it is plausibly
// text: valid UTF-8, mostly printable. Binary resources (images,
// archives) stay unscanned rather than becoming entropy findings.
func decodeTextBlob(blob string) (string, bool) {
	if len(blob) > 1<<20 {
		blob = blob[:1<<20]
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(blob))
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(blob))
		if err != nil {
			return "", false
		}
	}
	if len(decoded) == 0 || !utf8.Valid(decoded) {
		return "", false
	}
	printable := 0
	for _, r := range string(decoded) {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			printable++
		}
	}
	if printable*10 < len([]rune(string(decoded)))*9 {
		return "", false
	}
	return string(decoded), true
}
