// Package service installs and removes the launchd LaunchAgent that keeps
// the daemon running.
package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// Label is the launchd job label.
const Label = "com.kyleking.sys-guardian"

const (
	dirPerm  = 0o750
	filePerm = 0o600
	// Past the 20s exit timeout after which launchd kills the job.
	bootoutTimeout = 30 * time.Second
	bootoutPoll    = 100 * time.Millisecond
)

// ProcessType=Interactive keeps app-level resource limits: Background-class
// jobs are what launchd sheds first as "inefficient" under load.
const plistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key>
	<array><string>%s</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ThrottleInterval</key><integer>10</integer>
	<key>ProcessType</key><string>Interactive</string>
	<key>StandardOutPath</key><string>%s/daemon.log</string>
	<key>StandardErrorPath</key><string>%s/daemon.log</string>
</dict>
</plist>
`

// PlistPath is where the agent definition lives.
func PlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolving home: %w", err)
	}

	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist"), nil
}

// Install writes the plist for the current executable and bootstraps it. A
// symlinked executable is recorded as the link, which survives upgrades.
func Install(ctx context.Context, logDir string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolving executable: %w", err)
	}
	if err := os.MkdirAll(logDir, dirPerm); err != nil {
		return "", fmt.Errorf("creating log dir: %w", err)
	}

	plist, err := PlistPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(plist), dirPerm); err != nil {
		return "", fmt.Errorf("creating LaunchAgents dir: %w", err)
	}
	body := fmt.Sprintf(plistTemplate, Label, exe, logDir, logDir)
	if err := os.WriteFile(plist, []byte(body), filePerm); err != nil {
		return "", fmt.Errorf("writing plist: %w", err)
	}

	domain := "gui/" + strconv.Itoa(os.Getuid())
	if Running(ctx) {
		//nolint:gosec // G204: fixed binary, constant label
		if out, err := exec.CommandContext(ctx, "launchctl", "bootout", domain+"/"+Label).CombinedOutput(); err != nil {
			return plist, fmt.Errorf("launchctl bootout: %w: %s", err, string(out))
		}
		if err := waitGone(ctx); err != nil {
			return plist, err
		}
	}
	//nolint:gosec // G204: fixed binary, operator-owned paths
	if out, err := exec.CommandContext(ctx, "launchctl", "bootstrap", domain, plist).CombinedOutput(); err != nil {
		return plist, fmt.Errorf("launchctl bootstrap: %w: %s", err, string(out))
	}

	return plist, nil
}

// bootout returns while the job is still exiting, and bootstrap fails until it is gone.
func waitGone(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, bootoutTimeout)
	defer cancel()
	for Running(ctx) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the old agent to exit: %w", ctx.Err())
		case <-time.After(bootoutPoll):
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("waiting for the old agent to exit: %w", err)
	}

	return nil
}

// Uninstall bootouts the agent and deletes its plist.
func Uninstall(ctx context.Context) error {
	plist, err := PlistPath()
	if err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	//nolint:gosec // G204: fixed binary, constant label
	bootout := exec.CommandContext(ctx, "launchctl", "bootout", domain+"/"+Label).Run()
	rmErr := os.Remove(plist)
	if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("removing plist: %w", rmErr)
	}
	if bootout != nil && errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("launchctl bootout: %w", bootout)
	}

	return nil
}

// Running reports whether the agent is currently bootstrapped.
func Running(ctx context.Context) bool {
	domain := "gui/" + strconv.Itoa(os.Getuid())

	//nolint:gosec // G204: fixed binary, constant label
	return exec.CommandContext(ctx, "launchctl", "print", domain+"/"+Label).Run() == nil
}
