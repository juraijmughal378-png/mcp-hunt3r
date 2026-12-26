package servercard

// Card-vs-live reconciliation. A card is advisory pre-connection
// identity; the handshake is what the client actually connected to.
// Divergence between the two is the impersonation/stale-card signal
// neither document shows alone: a card claiming one vendor/version/
// website while the live server reports another, security-relevant
// extensionsInfo the live server never declared, or a live endpoint
// the card never advertised. Only fields both sides actually state
// are compared — absence on either side is never a mismatch, and
// display text (title/description) is not compared because cards
// legitimately truncate it.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

const RuleMismatch = "MCP-SERVER-CARD-MISMATCH"

// Live is the live handshake identity a card is reconciled against:
// serverInfo + declared extensions from initialize/server-discover,
// plus the endpoint actually connected to when known.
type Live struct {
	Info       *surface.ServerInfo
	Extensions map[string]any
	RemoteURL  string
}

// ParseLive accepts a bare serverInfo, an initialize/discover result,
// or a full JSON-RPC response wrapping one.
func ParseLive(data []byte) (Live, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Live{}, fmt.Errorf("live identity: %w", err)
	}
	raw := data
	if inner, ok := top["result"]; ok {
		raw = inner
	}
	init := surface.ParseInitializeResult(raw)
	if init.ServerInfo != nil {
		return Live{Info: init.ServerInfo, Extensions: init.ServerExtensions}, nil
	}
	var info surface.ServerInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.Name == "" {
		return Live{}, fmt.Errorf("live identity: no serverInfo found")
	}
	return Live{Info: &info}, nil
}

// Reconcile compares every card in data (single card or catalog
// inline cards) against the live handshake. Catalog entries that
// only carry a URL are not fetched and not reconciled.
func Reconcile(data []byte, live Live) (Result, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Result{}, fmt.Errorf("server card: %w", err)
	}
	var res Result
	if rawEntries, ok := top["entries"]; ok {
		var entries []struct {
			Identifier string          `json:"identifier"`
			Data       json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rawEntries, &entries); err != nil {
			return Result{}, fmt.Errorf("ai catalog entries: %w", err)
		}
		for i, e := range entries {
			if len(e.Data) == 0 {
				continue
			}
			var card Card
			if json.Unmarshal(e.Data, &card) == nil {
				res.reconcileCard(card, fmt.Sprintf("entries[%d].data", i), live)
			}
		}
	} else {
		var card Card
		if err := json.Unmarshal(data, &card); err != nil {
			return Result{}, fmt.Errorf("server card: %w", err)
		}
		res.reconcileCard(card, "card", live)
	}
	res.finish()
	// finish() adds the generic "reconcile before trusting" note;
	// here reconciliation is exactly what ran.
	kept := res.NotChecked[:0]
	for _, n := range res.NotChecked {
		if !strings.Contains(n, "reconcile identity") {
			kept = append(kept, n)
		}
	}
	res.NotChecked = kept
	return res, nil
}

func (r *Result) reconcileCard(card Card, base string, live Live) {
	r.Cards++
	server := card.Name
	if server == "" {
		server = "(unnamed card)"
	}
	if live.Info == nil {
		r.NotChecked = append(r.NotChecked, base+": no live serverInfo supplied; card not reconciled")
		return
	}
	info := live.Info
	// Name: card is reverse-DNS namespace/name; live name is usually
	// the short name. Related when either normalized form contains
	// the other or shares the final path segment.
	if card.Name != "" && info.Name != "" && !namesRelated(card.Name, info.Name) {
		r.add(RuleMismatch, surface.SeverityHigh, 0.85, server, base+".name",
			fmt.Sprintf("card name %q is unrelated to live serverInfo name %q; the card describes a different server than the one answering", card.Name, info.Name),
			card.Name+" vs "+info.Name)
	}
	if card.Version != "" && info.Version != "" &&
		!strings.EqualFold(strings.TrimPrefix(card.Version, "v"), strings.TrimPrefix(info.Version, "v")) {
		r.add(RuleMismatch, surface.SeverityMedium, 0.8, server, base+".version",
			fmt.Sprintf("card version %q differs from live serverInfo version %q; a stale or swapped card misstates what clients connect to (advisory-vs-live skew)", card.Version, info.Version),
			card.Version+" vs "+info.Version)
	}
	if card.WebsiteURL != "" && info.WebsiteURL != "" {
		ch, lh := hostOf(card.WebsiteURL), hostOf(info.WebsiteURL)
		if ch != "" && lh != "" && ch != lh {
			r.add(RuleMismatch, surface.SeverityHigh, 0.85, server, base+".websiteUrl",
				fmt.Sprintf("card websiteUrl host %q differs from live serverInfo websiteUrl host %q; identity claims point at different vendors", ch, lh),
				ch+" vs "+lh)
		}
	}
	// extensionsInfo the live server never declared: a card must not
	// pre-trust security behaviour the handshake does not offer.
	if len(card.ExtInfo) > 0 && live.Extensions != nil {
		keys := make([]string, 0, len(card.ExtInfo))
		for k := range card.ExtInfo {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, ok := live.Extensions[k]; !ok {
				r.add(RuleMismatch, surface.SeverityHigh, 0.85, server, base+".extensionsInfo."+k,
					"card extensionsInfo claims "+k+" but the live handshake never declared it; do not pre-trust extension behaviour from the card alone", k)
			}
		}
	}
	// Live endpoint the card never advertised (only when the card
	// advertises remotes at all and the live URL is known).
	if live.RemoteURL != "" && len(card.Remotes) > 0 {
		liveHost := hostOf(live.RemoteURL)
		advertised := false
		for _, rem := range card.Remotes {
			r.Remotes++
			if hostOf(stripTemplateVars(rem.URL)) == liveHost && liveHost != "" {
				advertised = true
			}
		}
		if liveHost != "" && !advertised {
			r.add(RuleMismatch, surface.SeverityMedium, 0.8, server, base+".remotes",
				"live endpoint host "+liveHost+" is not among the card's advertised remotes; discovery led the client somewhere the card never named", liveHost)
		}
	}
}

func namesRelated(cardName, liveName string) bool {
	norm := func(s string) string {
		s = strings.ToLower(s)
		var b strings.Builder
		for _, r := range s {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	c, l := norm(cardName), norm(liveName)
	if c == "" || l == "" {
		return true
	}
	if strings.Contains(c, l) || strings.Contains(l, c) {
		return true
	}
	seg := cardName
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	return norm(seg) == l
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(u.Hostname(), "www."), "."))
}
