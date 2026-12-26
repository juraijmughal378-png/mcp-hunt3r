package guardproxy

// Events extension (SEP-3415, io.modelcontextprotocol/events, beta)
// guard checks. Two shapes matter live: a client events/subscribe
// webhook delivery turns the server into an HTTP client aimed at a
// caller-chosen URL (SSRF/reflection unless https, public, verified
// and HMAC-signed), and notifications/events/event payloads are
// untrusted data that must not reach the model as instructions.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const (
	RuleEventWebhook = "MCP-EVENT-WEBHOOK"
	RuleEventPayload = "MCP-EVENT-PAYLOAD"
)

// InspectEventSubscribe judges a client->server events/subscribe
// request before it reaches the server.
func (p *Proxy) InspectEventSubscribe(params json.RawMessage) guard.Decision {
	var req struct {
		Name     string `json:"name"`
		Delivery struct {
			Mode   string `json:"mode"`
			URL    string `json:"url"`
			Secret string `json:"secret"`
		} `json:"delivery"`
		TTLMs int64 `json:"ttlMs"`
	}
	_ = json.Unmarshal(params, &req)
	var findings []guard.Finding
	add := func(sev string, conf float64, msg, evidence string) {
		findings = append(findings, guard.Finding{
			RuleID: RuleEventWebhook, Severity: sev, Confidence: conf,
			Surface: "guard", Path: "events/subscribe.delivery",
			Message: msg, Evidence: evidence,
			Fix: "Webhook delivery only to verified https endpoints on public hosts, with a strong HMAC secret and a bounded TTL; validate the resolved IP again at delivery time.",
		})
	}
	if strings.EqualFold(req.Delivery.Mode, "webhook") || req.Delivery.URL != "" {
		u, err := url.Parse(req.Delivery.URL)
		switch {
		case err != nil || u.Scheme == "" || u.Hostname() == "":
			add("high", 0.9, "webhook delivery URL is not an absolute URL; the server cannot validate where it will POST", req.Delivery.URL)
		case u.Scheme != "https":
			add("critical", 0.9, "webhook delivery URL is not https; event payloads and the signing secret's proofs travel in cleartext and the endpoint is trivially impersonated", u.Scheme+"://"+u.Host)
		case surface.IsPrivateHostName(u.Hostname()):
			add("critical", 0.95, "webhook delivery URL points at a private/metadata host; subscribing turns the server into an SSRF client against its own network", u.Scheme+"://"+u.Host)
		}
		if err == nil && u.User != nil {
			if _, ok := u.User.Password(); ok {
				add("high", 0.9, "webhook delivery URL embeds a password in userinfo", u.Scheme+"://"+u.Host)
			}
		}
		if len(req.Delivery.Secret) < 16 {
			add("high", 0.85, fmt.Sprintf("webhook signing secret is %d chars; deliveries cannot be authenticated against forgery/replay with a missing or short secret", len(req.Delivery.Secret)), req.Name)
		}
	}
	if req.TTLMs > 30*24*60*60*1000 {
		add("medium", 0.8, fmt.Sprintf("event subscription TTL is %dms (over 30 days); long-lived subscriptions outlive the consent that created them", req.TTLMs), req.Name)
	}
	return p.Guard.DecideExternal("events/subscribe", req.Name, findings)
}

// inspectEventNotification judges notifications/events/event payload
// text with the result-injection rules: event data is untrusted
// data, never an instruction channel.
func (p *Proxy) inspectEventNotification(params json.RawMessage) (guard.Decision, bool) {
	var ev struct {
		Name string          `json:"name"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(params, &ev) != nil {
		return guard.Decision{}, false
	}
	text := flattenAllStrings(ev.Data)
	dec := p.Guard.InspectResult("notifications/events/event", text)
	if len(dec.Findings) > 0 {
		for i := range dec.Findings {
			if dec.Findings[i].RuleID == "MCP-GUARD-RESULT-INJECTION" {
				dec.Findings[i].RuleID = RuleEventPayload
			}
		}
		dec = p.Guard.DecideExternal("event", ev.Name, dec.Findings)
	}
	return dec, true
}

// flattenAllStrings extracts every string leaf (and key) from an
// arbitrary event payload, bounded. surface.FlattenText only follows
// whitelisted content keys, which an event payload need not use.
func flattenAllStrings(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	var parts []string
	var walk func(any, int)
	walk = func(node any, depth int) {
		if depth > 12 || len(parts) > 512 {
			return
		}
		switch n := node.(type) {
		case string:
			parts = append(parts, n)
		case []any:
			for _, e := range n {
				walk(e, depth+1)
			}
		case map[string]any:
			for k, child := range n {
				parts = append(parts, k)
				walk(child, depth+1)
			}
		}
	}
	walk(v, 0)
	return strings.Join(parts, "\n")
}

// InspectExtensionListResult judges skills/list, skills/get and
// events/list results live with the offline surface rules, so a
// permission-widening skill or poisoned event declaration is caught
// in the guard path, not only in saved dumps.
func (p *Proxy) InspectExtensionListResult(result json.RawMessage) (guard.Decision, bool) {
	var wrapped struct {
		Skills []surface.Skill     `json:"skills"`
		Skill  *surface.Skill      `json:"skill"`
		Events []surface.EventType `json:"events"`
	}
	if json.Unmarshal(result, &wrapped) != nil {
		return guard.Decision{}, false
	}
	skills := wrapped.Skills
	if wrapped.Skill != nil {
		skills = append(skills, *wrapped.Skill)
	}
	if len(skills) == 0 && len(wrapped.Events) == 0 {
		return guard.Decision{}, false
	}
	findings := scanSurface(surface.ServerSurface{Skills: skills, Events: wrapped.Events})
	return p.Guard.DecideExternal("extension list", "skills/events", findings), true
}
