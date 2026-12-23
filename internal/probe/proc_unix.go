//go:build !windows

package probe

import (
	"os/exec"
	"syscall"
)

// setProcessGroup puts the probed server in its own process group so
// the whole tree (shell wrappers, npx -> node, deliberate forks) can
// be killed together. It also means terminal Ctrl-C no longer reaches
// the child directly; the CLI forwards interrupt via context instead.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	// Negative pid: signal the group. Fall back to the direct child
	// if the group is already gone.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
