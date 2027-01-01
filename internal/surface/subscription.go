package surface

// subscriptions/listen filter parsing (2026-07-28, SEP-2575). The
// client opts in per notification type; the server acknowledges the
// subset it honours and MUST NOT send types that were not explicitly
// requested. Only explicit true / listed URIs are opt-ins: false and
// omission are the same "not subscribed". A resources/updated URI may
// be a sub-resource of a subscribed URI, so exact-match-only checking
// would false-positive legitimate updates.

import (
	"encoding/json"
	"fmt"
	"strings"
)

const RuleSubscriptionFilter = "MCP-SUBSCRIPTION-FILTER"

// SubscriptionFilter is one parsed notifications filter (a listen
// request's, or an acknowledgement's honoured subset).
type SubscriptionFilter struct {
	Present   bool
	Tools     bool
	Prompts   bool
	Resources bool
	URIs      []string
	// TaskIDs is notifications.taskIds (tasks extension,
	// SEP-2663): the exact task handles whose notifications/tasks
	// DetailedTask pushes this filter opts into. Empty when the
	// field is absent or malformed — a malformed taskIds field
	// grants nothing at all, because taskIds are bearer handles
	// and a lenient partial read is how filter checks get bypassed.
	TaskIDs   []string
	Malformed []string
}

// ParseSubscriptionFilter parses params.notifications from a
// subscriptions/listen request or a subscriptions/acknowledged
// notification. Malformed shapes are recorded, never guessed at:
// a non-boolean flag a lenient client reads as truthy is exactly how
// filter checks get bypassed.
func ParseSubscriptionFilter(params json.RawMessage) SubscriptionFilter {
	var root map[string]json.RawMessage
	if json.Unmarshal(params, &root) != nil {
		return SubscriptionFilter{Malformed: []string{"params are not an object"}}
	}
	raw, ok := root["notifications"]
	if !ok {
		return SubscriptionFilter{}
	}
	var fields map[string]json.RawMessage
	if string(raw) == "null" || json.Unmarshal(raw, &fields) != nil {
		return SubscriptionFilter{Present: true, Malformed: []string{"notifications filter is not an object"}}
	}
	f := SubscriptionFilter{Present: true}
	boolField := func(name string, dst *bool) {
		v, ok := fields[name]
		if !ok {
			return
		}
		var b bool
		if json.Unmarshal(v, &b) != nil {
			f.Malformed = append(f.Malformed, name+" is not a boolean")
			return
		}
		*dst = b
	}
	boolField("toolsListChanged", &f.Tools)
	boolField("promptsListChanged", &f.Prompts)
	boolField("resourcesListChanged", &f.Resources)
	if v, ok := fields["taskIds"]; ok {
		var ids []json.RawMessage
		if json.Unmarshal(v, &ids) != nil {
			f.Malformed = append(f.Malformed, "taskIds is not an array")
		} else {
			seen := map[string]bool{}
			malformed := false
			for _, rawID := range ids {
				var id string
				if json.Unmarshal(rawID, &id) != nil || id == "" || len(id) > 1024 {
					malformed = true
					continue
				}
				if !seen[id] {
					seen[id] = true
					f.TaskIDs = append(f.TaskIDs, id)
				}
			}
			if malformed {
				f.Malformed = append(f.Malformed, "taskIds entry is not a non-empty string")
				f.TaskIDs = nil // malformed field grants nothing
			} else if len(f.TaskIDs) > 512 {
				f.Malformed = append(f.Malformed, "taskIds exceeds the tracked bound")
				f.TaskIDs = f.TaskIDs[:512]
			}
		}
	}
	if v, ok := fields["resourceSubscriptions"]; ok {
		var uris []json.RawMessage
		if json.Unmarshal(v, &uris) != nil {
			f.Malformed = append(f.Malformed, "resourceSubscriptions is not an array")
		} else {
			for _, u := range uris {
				var s string
				if json.Unmarshal(u, &s) != nil || s == "" {
					f.Malformed = append(f.Malformed, "resourceSubscriptions entry is not a non-empty string")
					continue
				}
				f.URIs = append(f.URIs, s)
			}
		}
	}
	return f
}

// Allows reports whether this filter opts in to a notification type.
// uri is consulted for notifications/resources/updated (the updated
// URI, sub-resources allowed) and for notifications/tasks (the exact
// taskId; handles match exactly, never by prefix).
func (f SubscriptionFilter) Allows(method, uri string) bool {
	switch method {
	case "notifications/tools/list_changed":
		return f.Tools
	case "notifications/prompts/list_changed":
		return f.Prompts
	case "notifications/resources/list_changed":
		return f.Resources
	case "notifications/tasks":
		for _, id := range f.TaskIDs {
			if uri == id {
				return true
			}
		}
	case "notifications/resources/updated":
		for _, sub := range f.URIs {
			if uri == sub || isSubResource(sub, uri) {
				return true
			}
		}
	}
	return false
}

// isSubResource: uri sits under subscribed sub at a path/query
// boundary (docs://guide -> docs://guide/intro), not merely sharing
// a string prefix (docs://guidebook is not under docs://guide).
func isSubResource(sub, uri string) bool {
	if !strings.HasPrefix(uri, sub) || len(uri) == len(sub) {
		return false
	}
	if strings.HasSuffix(sub, "/") {
		return true
	}
	switch uri[len(sub)] {
	case '/', '?', '#':
		return true
	}
	return false
}

// SupersetOf returns human-readable entries this filter (an ack)
// honours that the requested filter never asked for. TaskIDs are
// deliberately excluded: they are bearer handles and must never
// appear in finding evidence; the guard judges acked-but-unrequested
// taskIds separately with salted hash prefixes.
func (f SubscriptionFilter) SupersetOf(req SubscriptionFilter) []string {
	var out []string
	if f.Tools && !req.Tools {
		out = append(out, "toolsListChanged")
	}
	if f.Prompts && !req.Prompts {
		out = append(out, "promptsListChanged")
	}
	if f.Resources && !req.Resources {
		out = append(out, "resourcesListChanged")
	}
	for _, uri := range f.URIs {
		found := false
		for _, r := range req.URIs {
			if uri == r {
				found = true
				break
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("resourceSubscriptions[%s]", uri))
		}
	}
	return out
}

// SubscriptionID extracts params._meta subscriptionId as a comparable
// JSON key (the listen request's JSON-RPC id, string or number).
func SubscriptionID(params json.RawMessage) (string, bool) {
	var root struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &root) != nil {
		return "", false
	}
	raw, ok := root.Meta["io.modelcontextprotocol/subscriptionId"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	return string(raw), true
}
