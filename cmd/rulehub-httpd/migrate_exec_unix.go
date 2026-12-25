//go:build !windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func runShellCommand(cmdStr string) (string, error) {
	cmd := exec.Command("sh", "-c", cmdStr)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func isMihomoArgv0(arg0 string) bool {
	base := strings.ToLower(filepath.Base(arg0))
	switch base {
	case "clash", "mihomo":
		return true
	}
	if strings.Contains(base, "sh") || strings.Contains(base, "rulehub") || strings.Contains(base, "grep") || strings.Contains(base, "merlinclash") {
		return false
	}
	return strings.Contains(base, "mihomo") || strings.Contains(base, "clash")
}

func detectLiveMihomoProcess() (mihomoBin, workdir, activeYAML string) {
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			if _, perr := strconv.Atoi(ent.Name()); perr != nil {
				continue
			}
			procDir := filepath.Join("/proc", ent.Name())
			raw, rerr := os.ReadFile(filepath.Join(procDir, "cmdline"))
			if rerr != nil || len(raw) == 0 {
				continue
			}
			parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
			if len(parts) == 0 || !isMihomoArgv0(parts[0]) {
				continue
			}
			exe := parts[0]
			if target, lerr := os.Readlink(filepath.Join(procDir, "exe")); lerr == nil && target != "" {
				exe = strings.TrimSuffix(target, " (deleted)")
			}
			var wd, cfg string
			for i := 1; i < len(parts); i++ {
				a := parts[i]
				switch {
				case a == "-d" && i+1 < len(parts):
					wd = parts[i+1]
					i++
				case strings.HasPrefix(a, "-d="):
					wd = strings.TrimPrefix(a, "-d=")
				case a == "-f" && i+1 < len(parts):
					cfg = parts[i+1]
					i++
				case strings.HasPrefix(a, "-f="):
					cfg = strings.TrimPrefix(a, "-f=")
				}
			}
			if exe != "" {
				return exe, wd, cfg
			}
		}
	}
	for _, cand := range []string{
		"/koolshare/bin/clash",
		"/koolshare/merlinclash/clash",
		"/koolshare/bin/mihomo",
		"/koolshare/merlinclash/mihomo",
	} {
		if info, serr := os.Stat(cand); serr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, "", ""
		}
	}
	return "", "", ""
}
