//go:build windows

package main

import (
	"bytes"
	"os/exec"
	"syscall"
)

func runShellCommand(cmdStr string) (string, error) {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: "cmd.exe /C " + cmdStr,
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func detectLiveMihomoProcess() (mihomoBin, workdir, activeYAML string) {
	return "", "", ""
}
