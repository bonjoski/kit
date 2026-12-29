//go:build unix

package proc

import (
	"os/exec"
	"syscall"
)

func configurePlatformCancel(cmd *exec.Cmd, setpgid bool) {
	if setpgid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if setpgid {
			if cmd.Process.Pid <= 0 {
				return nil
			}
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
}
