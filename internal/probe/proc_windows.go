//go:build windows

package probe

import "os/exec"

// Windows has no POSIX process groups; killing the direct child plus
// cmd.WaitDelay bounds the probe, but a grandchild that outlives its
// parent is not reaped here (a Job Object would be needed for that).
func setProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
