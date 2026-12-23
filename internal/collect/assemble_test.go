package collect

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

func TestAssembleRecordsTruncation(t *testing.T) {
	a := Assemble("srv", "",
		Result[surface.Tool]{Items: []surface.Tool{{Name: "read", Description: "read a file"}}, Truncated: true, Reason: "item cap 1024 reached"},
		Result[surface.Prompt]{}, Result[surface.Resource]{}, Result[surface.ResourceTemplate]{})
	if len(a.Truncated) != 1 || !strings.Contains(a.Truncated[0], "tools collection truncated") {
		t.Fatalf("truncated=%v", a.Truncated)
	}
	joined := strings.Join(a.Surface.NotScanned, ";")
	if !strings.Contains(joined, "truncated") || !strings.Contains(joined, "instructions not collected") {
		t.Fatalf("NotScanned=%v", a.Surface.NotScanned)
	}
	res := ScanAssembled(a)
	if res.Coverage.ToolsScanned != 1 {
		t.Fatalf("coverage=%+v", res.Coverage)
	}
}
