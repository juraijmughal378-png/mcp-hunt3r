// Package collect is the probe-side pagination and change-signal
// logic. It performs no I/O itself: the caller supplies a page fetcher
// bound to an explicit, authorized probe session, and collect enforces
// the caps a hostile server must not exceed — page count, item count,
// cursor loops and oversized cursors.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
)

// Page is one page of a list result. HasNext distinguishes "no
// nextCursor" (last page) from nextCursor:"" — an empty string is a
// valid opaque cursor per spec and must be followed, not treated as
// the end.
type Page[T any] struct {
	Items      []T
	NextCursor string
	HasNext    bool
}

// DecodePage parses one list result strictly: the result must be an
// object, the items key must be present and an array, and nextCursor
// when present must be a string. A hostile or broken server that
// hides later pages behind a numeric/object nextCursor, or omits the
// items key, must surface as a collection failure (recorded in
// NotScanned) — never as a clean, complete, empty list. A null
// nextCursor is tolerated as absent: sloppy servers emit it and it
// cannot hide a page the client could have followed.
func DecodePage[T any](result json.RawMessage, key string) (Page[T], error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(result, &raw); err != nil {
		return Page[T]{}, fmt.Errorf("list result is not an object: %w", err)
	}
	items, ok := raw[key]
	if !ok {
		return Page[T]{}, fmt.Errorf("list result has no %q key", key)
	}
	var page Page[T]
	if err := json.Unmarshal(items, &page.Items); err != nil {
		return Page[T]{}, fmt.Errorf("list result %q is not an array of entries: %w", key, err)
	}
	if next, ok := raw["nextCursor"]; ok && string(next) != "null" {
		if err := json.Unmarshal(next, &page.NextCursor); err != nil {
			return Page[T]{}, fmt.Errorf("nextCursor is not a string; later pages cannot be followed")
		}
		page.HasNext = true
	}
	return page, nil
}

// Fetcher retrieves one page. hasCursor is false only for the first
// page; a later page may legitimately be addressed by cursor "".
type Fetcher[T any] func(ctx context.Context, cursor string, hasCursor bool) (Page[T], error)

// Limits bound collection. Zero values take defaults.
type Limits struct {
	MaxPages       int // default 20
	MaxItems       int // default 1024
	MaxCursorBytes int // default 4096
}

func (l Limits) withDefaults() Limits {
	if l.MaxPages <= 0 {
		l.MaxPages = 20
	}
	if l.MaxItems <= 0 {
		l.MaxItems = 1024
	}
	if l.MaxCursorBytes <= 0 {
		l.MaxCursorBytes = 4096
	}
	return l
}

// Result is a collected list plus honest truncation reporting.
type Result[T any] struct {
	Items     []T
	Pages     int
	Truncated bool   // a cap stopped collection before the last page
	Reason    string // why collection stopped early, when Truncated
}

// Paginate follows cursors until the last page or a cap. A repeated
// cursor is a hostile loop and stops collection as truncated rather
// than spinning; fetcher errors propagate.
func Paginate[T any](ctx context.Context, fetch Fetcher[T], limits Limits) (Result[T], error) {
	limits = limits.withDefaults()
	var res Result[T]
	seen := map[string]bool{}
	cursor := ""
	hasCursor := false
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		page, err := fetch(ctx, cursor, hasCursor)
		if err != nil {
			return res, err
		}
		res.Pages++
		for _, item := range page.Items {
			if len(res.Items) >= limits.MaxItems {
				res.Truncated = true
				res.Reason = fmt.Sprintf("item cap %d reached", limits.MaxItems)
				return res, nil
			}
			res.Items = append(res.Items, item)
		}
		if !page.HasNext {
			return res, nil
		}
		if len(page.NextCursor) > limits.MaxCursorBytes {
			res.Truncated = true
			res.Reason = "oversized pagination cursor"
			return res, nil
		}
		if seen[page.NextCursor] {
			res.Truncated = true
			res.Reason = "pagination cursor loop"
			return res, nil
		}
		if res.Pages >= limits.MaxPages {
			res.Truncated = true
			res.Reason = fmt.Sprintf("page cap %d reached", limits.MaxPages)
			return res, nil
		}
		seen[page.NextCursor] = true
		cursor = page.NextCursor
		hasCursor = true
	}
}

// ListChanged is a notifications/*/list_changed signal observed during
// a probe session. A tool list changing mid-session is a rug-pull
// signal: the surface that was scanned is no longer the surface being
// served, so callers must re-collect and re-scan before trusting it.
type ListChanged struct {
	Kind   string // tools|prompts|resources
	Method string // raw notification method
}

// ParseListChanged recognises list_changed notifications.
func ParseListChanged(method string) (ListChanged, bool) {
	switch method {
	case "notifications/tools/list_changed":
		return ListChanged{Kind: "tools", Method: method}, true
	case "notifications/prompts/list_changed":
		return ListChanged{Kind: "prompts", Method: method}, true
	case "notifications/resources/list_changed":
		return ListChanged{Kind: "resources", Method: method}, true
	}
	return ListChanged{}, false
}
