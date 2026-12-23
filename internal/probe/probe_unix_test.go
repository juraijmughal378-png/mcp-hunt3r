//go:build !windows

package probe

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
)

func pidAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func waitDead(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("process %d still alive", pid)
}

func readPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("pid file never appeared")
	return 0
}

// Hostile server forks a grandchild that inherits stdout and never
// answers: the timeout must still fire (pipe held open by grandchild
// must not block the read) and the grandchild must be killed.
func TestStdioGrandchildTimeoutAndKill(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Stdio(ctx, config.Server{Name: "fork", Command: "sh",
		Args: []string{"-c", "sleep 10 & echo $! > " + pidFile + "; sleep 10"}})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout not enforced against grandchild: %v", elapsed)
	}
	waitDead(t, readPID(t, pidFile))
}

// Even a grandchild that escapes the process group (setsid) and holds
// stdout must not hang the probe past its timeout.
func TestStdioSetsidGrandchildDoesNotHang(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	script := writePy(t, `
import subprocess, time
p = subprocess.Popen(["sleep","10"], start_new_session=True)
open("`+pidFile+`","w").write(str(p.pid))
time.sleep(10)
`)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Stdio(ctx, config.Server{Name: "setsid", Command: "python3", Args: []string{script}})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("setsid grandchild hung probe: %v", elapsed)
	}
	// The escapee itself is beyond group kill; clean it up ourselves.
	if pid := readPID(t, pidFile); pidAlive(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// On the success path, background children must not be left running.
func TestStdioSuccessKillsGrandchild(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	script := writePy(t, `
import subprocess, sys, json
p = subprocess.Popen(["sleep","10"])
open("`+pidFile+`","w").write(str(p.pid))
`+respondPy)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tools, err := Stdio(ctx, config.Server{Name: "bg", Command: "python3", Args: []string{script}})
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
	waitDead(t, readPID(t, pidFile))
}
