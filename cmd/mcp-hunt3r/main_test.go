package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

func TestValidProbeTimeout(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, 999 * time.Hour, maxProbeTimeout + time.Second} {
		if validProbeTimeout(d) {
			t.Errorf("%v accepted", d)
		}
	}
	for _, d := range []time.Duration{time.Millisecond, 15 * time.Second, maxProbeTimeout} {
		if !validProbeTimeout(d) {
			t.Errorf("%v rejected", d)
		}
	}
}

// A hostile config listing thousands of servers is capped per run.
func TestProbeTargetsCap(t *testing.T) {
	f := &config.File{Path: "x.json"}
	for i := 0; i < maxProbeServers+50; i++ {
		f.Servers = append(f.Servers, config.Server{Name: fmt.Sprint(i)})
	}
	targets, skipped := probeTargets([]*config.File{f})
	if len(targets) != maxProbeServers || skipped != 50 {
		t.Fatalf("targets=%d skipped=%d", len(targets), skipped)
	}
}

func TestDisplayNameStripsEscapes(t *testing.T) {
	if got := displayName("a\x1b[31mb\x07c"); got != "a[31mbc" {
		t.Fatalf("got %q", got)
	}
}

// Invalid --timeout is rejected before any server is executed.
func TestCmdProbeRejectsBadTimeout(t *testing.T) {
	if code := cmdProbe([]string{"--timeout", "999h", "../../examples/probe-demo.mcp.json"}); code != 1 {
		t.Fatalf("code=%d", code)
	}
	if code := cmdProbe([]string{"--timeout", "0", "../../examples/probe-demo.mcp.json"}); code != 1 {
		t.Fatalf("code=%d", code)
	}
}
