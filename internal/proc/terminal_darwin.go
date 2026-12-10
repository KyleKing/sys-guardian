//go:build darwin

package proc

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Terminal returns a writer for the terminal where pid leads the foreground job.
func Terminal(pid int32) (func(string) error, bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil || k.Eproc.Pgid != pid || k.Eproc.Tpgid != pid {
		return nil, false
	}
	path, ok := ttyPath(k.Eproc.Tdev)
	if !ok {
		return nil, false
	}

	return func(text string) error { return writeTTY(path, text) }, true
}

func ttyPath(dev int32) (string, bool) {
	paths, err := filepath.Glob("/dev/ttys*")
	if err != nil {
		return "", false
	}
	for _, path := range paths {
		var st unix.Stat_t
		if unix.Stat(path, &st) == nil && st.Rdev == dev {
			return path, true
		}
	}

	return "", false
}

func writeTTY(path, text string) error {
	// Nonblocking, so a pane that stopped reading cannot stall the guard.
	flags := os.O_WRONLY | syscall.O_NOCTTY | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0) //nolint:gosec // G304: a /dev/ttys* entry
	if err != nil {
		return fmt.Errorf("opening terminal: %w", err)
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("writing to terminal: %w", err)
	}

	return nil
}
