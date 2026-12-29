//go:build !unix

package proc

import "os/exec"

func configurePlatformCancel(cmd *exec.Cmd, _ bool) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}
