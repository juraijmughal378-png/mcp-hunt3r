package collect

import (
	"context"
	"testing"
)

func TestPaginateFollowsCursors(t *testing.T) {
	pages := map[string]Page[string]{
		"":   {Items: []string{"a", "b"}, NextCursor: "c1", HasNext: true},
		"c1": {Items: []string{"c"}, NextCursor: "c2", HasNext: true},
		"c2": {Items: []string{"d"}},
	}
	res, err := Paginate(context.Background(), func(_ context.Context, cursor string, _ bool) (Page[string], error) {
		return pages[cursor], nil
	}, Limits{})
	if err != nil || res.Truncated || len(res.Items) != 4 || res.Pages != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestPaginateCapsHostileServer(t *testing.T) {
	loop, err := Paginate(context.Background(), func(_ context.Context, _ string, _ bool) (Page[int], error) {
		return Page[int]{Items: []int{1}, NextCursor: "same", HasNext: true}, nil
	}, Limits{})
	if err != nil || !loop.Truncated || loop.Reason != "pagination cursor loop" {
		t.Fatalf("loop: %+v err=%v", loop, err)
	}
	flood, err := Paginate(context.Background(), func(_ context.Context, cursor string, _ bool) (Page[int], error) {
		return Page[int]{Items: make([]int, 100), NextCursor: cursor + "x", HasNext: true}, nil
	}, Limits{MaxItems: 250, MaxPages: 100})
	if err != nil || !flood.Truncated || len(flood.Items) != 250 {
		t.Fatalf("flood: items=%d truncated=%v err=%v", len(flood.Items), flood.Truncated, err)
	}
}

func TestParseListChanged(t *testing.T) {
	lc, ok := ParseListChanged("notifications/tools/list_changed")
	if !ok || lc.Kind != "tools" {
		t.Fatalf("lc=%+v ok=%v", lc, ok)
	}
	if _, ok := ParseListChanged("notifications/message"); ok {
		t.Fatal("unrelated notification must not parse as list_changed")
	}
}

func TestPaginateEmptyStringCursorIsValid(t *testing.T) {
	calls := 0
	res, err := Paginate(context.Background(), func(_ context.Context, cursor string, has bool) (Page[string], error) {
		calls++
		switch {
		case !has:
			return Page[string]{Items: []string{"a"}, NextCursor: "", HasNext: true}, nil
		case cursor == "":
			return Page[string]{Items: []string{"b"}}, nil
		}
		return Page[string]{}, nil
	}, Limits{})
	if err != nil || res.Truncated || len(res.Items) != 2 || calls != 2 {
		t.Fatalf("empty cursor not followed: %+v calls=%d err=%v", res, calls, err)
	}
	// But returning "" again is a loop.
	loop, _ := Paginate(context.Background(), func(_ context.Context, _ string, _ bool) (Page[int], error) {
		return Page[int]{Items: []int{1}, NextCursor: "", HasNext: true}, nil
	}, Limits{})
	if !loop.Truncated || loop.Reason != "pagination cursor loop" {
		t.Fatalf("empty-cursor loop missed: %+v", loop)
	}
}

func TestDecodePageStrict(t *testing.T) {
	for _, raw := range []string{
		`{"tools":[],"nextCursor":123}`,
		`{"tools":[],"nextCursor":{"x":1}}`,
		`{"nextCursor":"abc"}`,
		`{"tools":{}}`,
		`[]`,
	} {
		if _, err := DecodePage[map[string]any]([]byte(raw), "tools"); err == nil {
			t.Errorf("malformed page accepted: %s", raw)
		}
	}
	page, err := DecodePage[map[string]any]([]byte(`{"tools":[],"nextCursor":""}`), "tools")
	if err != nil || !page.HasNext || page.NextCursor != "" {
		t.Fatalf("empty cursor decode: %+v err=%v", page, err)
	}
	page, err = DecodePage[map[string]any]([]byte(`{"tools":[],"nextCursor":null}`), "tools")
	if err != nil || page.HasNext {
		t.Fatalf("null cursor should be absent: %+v err=%v", page, err)
	}
}
