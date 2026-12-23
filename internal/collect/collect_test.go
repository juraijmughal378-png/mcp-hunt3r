package collect

import (
	"context"
	"testing"
)

func TestPaginateFollowsCursors(t *testing.T) {
	pages := map[string]Page[string]{
		"":   {Items: []string{"a", "b"}, NextCursor: "c1"},
		"c1": {Items: []string{"c"}, NextCursor: "c2"},
		"c2": {Items: []string{"d"}},
	}
	res, err := Paginate(context.Background(), func(_ context.Context, cursor string) (Page[string], error) {
		return pages[cursor], nil
	}, Limits{})
	if err != nil || res.Truncated || len(res.Items) != 4 || res.Pages != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestPaginateCapsHostileServer(t *testing.T) {
	loop, err := Paginate(context.Background(), func(_ context.Context, _ string) (Page[int], error) {
		return Page[int]{Items: []int{1}, NextCursor: "same"}, nil
	}, Limits{})
	if err != nil || !loop.Truncated || loop.Reason != "pagination cursor loop" {
		t.Fatalf("loop: %+v err=%v", loop, err)
	}
	flood, err := Paginate(context.Background(), func(_ context.Context, cursor string) (Page[int], error) {
		return Page[int]{Items: make([]int, 100), NextCursor: cursor + "x"}, nil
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
