//go:build darwin

package proc_test

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"

	"github.com/kyleking/sys-guardian/internal/proc"
)

func TestList_FindsSelf(t *testing.T) {
	t.Parallel()
	procs, err := proc.List()
	if err != nil {
		t.Fatal(err)
	}
	self := int32(os.Getpid()) //nolint:gosec // G115: pids fit int32
	for _, p := range procs {
		if p.PID != self {
			continue
		}
		ppid := int32(os.Getppid()) //nolint:gosec // G115: pids fit int32
		if p.Footprint == 0 || p.PPID != ppid || p.Name == "" {
			t.Errorf("suspicious self snapshot: %+v", p)
		}
		if p.Created.IsZero() {
			t.Error("zero start time")
		}

		return
	}
	t.Errorf("self pid %d not listed among %d procs on %s", self, len(procs), runtime.GOOS)
}

func TestList_ReportsStopped(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // the canceled test context has already killed it
		if err := cmd.Wait(); err == nil {
			t.Error("stopped child exited cleanly")
		}
	})
	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(cmd.Process.Pid, &ws, syscall.WUNTRACED, nil); err != nil {
		t.Fatal(err)
	}
	procs, err := proc.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		if int(p.PID) == cmd.Process.Pid {
			if !p.Stopped {
				t.Errorf("stopped child not reported stopped: %+v", p)
			}

			return
		}
	}
	t.Error("stopped child not listed")
}
