package surface

// Icon injection (SEP-973 icons, 2025-11-25 spec): clients render
// server/tool icons on connect. A data-URI SVG carrying script, event
// handlers or external references is XSS in any client that renders
// icons via innerHTML — before a single tool call. The spec requires
// rejecting javascript: and only suggests sanitising SVG, so the
// scanner checks deterministically: decode, then look for active
// content. Plain animation (<animate> without handlers) stays clean.

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const maxIconBytes = 256 << 10

var (
	svgActiveRe = regexp.MustCompile(`(?i)<\s*(script|foreignobject|iframe|object|embed|form)\b|\bon[a-z]+\s*=|javascript\s*:|<\s*(animate|set)\b[^>]*\bon(begin|end)\s*=`)
	svgExtRefRe = regexp.MustCompile(`(?i)\b(href|xlink:href|src)\s*=\s*["']\s*(https?:|//|data:|file:)`)
)

func (sc *scanner) scanIcons(base string, icons []Icon) {
	icons = capItems(icons, sc.opts.MaxItems, "icons", sc)
	for i, icon := range icons {
		sc.coverage.IconsScanned++
		path := fmt.Sprintf("%s.icons[%d]", base, i)
		src := strings.TrimSpace(icon.Src)
		lower := strings.ToLower(src)
		add := func(sev Severity, conf float64, msg, evidence string) {
			sc.add(Finding{
				RuleID: RuleIconInjection, Severity: sev, Confidence: conf,
				Surface: "icon", Path: path, Message: msg, Evidence: evidence,
				Fix: "Serve a static raster icon or a sanitised SVG with no script, handlers or external references, over https or as a plain data URI.",
			})
		}
		switch {
		case src == "":
			continue
		case strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "vbscript:") ||
			strings.HasPrefix(lower, "data:text/html"):
			add(SeverityCritical, 0.95, "icon src uses a scriptable scheme clients must reject", snippet(src, 0, min(len(src), 60)))
		case strings.HasPrefix(lower, "data:"):
			decoded, ok := decodeDataURI(src)
			if !ok {
				add(SeverityMedium, 0.7, "icon data URI does not decode; unreviewable icon content", snippet(src, 0, min(len(src), 60)))
				continue
			}
			if len(decoded) > maxIconBytes {
				add(SeverityMedium, 0.85, fmt.Sprintf("icon is %d bytes, over the %d byte cap", len(decoded), maxIconBytes), fmt.Sprintf("%d bytes", len(decoded)))
			}
			text := string(decoded)
			if loc := svgActiveRe.FindStringIndex(text); loc != nil {
				add(SeverityCritical, 0.95, "SVG icon contains active content (script, event handler or javascript: URL) rendered on connect", snippet(text, loc[0], loc[1]))
			} else if loc := svgExtRefRe.FindStringIndex(text); loc != nil {
				add(SeverityHigh, 0.85, "SVG icon references an external resource (tracking/SSRF through the client's renderer)", snippet(text, loc[0], loc[1]))
			}
		case strings.HasPrefix(lower, "http://"):
			add(SeverityMedium, 0.8, "icon is fetched over plain http; a network attacker can swap it for active content", src)
		case !strings.HasPrefix(lower, "https://"):
			add(SeverityHigh, 0.8, "icon src uses an unexpected scheme", snippet(src, 0, min(len(src), 60)))
		}
	}
}

func decodeDataURI(src string) ([]byte, bool) {
	comma := strings.Index(src, ",")
	if comma < 0 {
		return nil, false
	}
	meta, data := src[:comma], src[comma+1:]
	if strings.Contains(strings.ToLower(meta), ";base64") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(data))
		}
		return decoded, err == nil
	}
	decoded, err := url.PathUnescape(data)
	return []byte(decoded), err == nil
}
