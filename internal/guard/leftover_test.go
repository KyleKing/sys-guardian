package guard_test

import (
	"syscall"
	"testing"
	"time"

	"github.com/kyleking/sys-guardian/internal/config"
	"github.com/kyleking/sys-guardian/internal/guard"
	"github.com/kyleking/sys-guardian/internal/proc"
)

func TestLeftoverPostgres(t *testing.T) {
	t.Parallel()
	const (
		runDir    = "/private/var/folders/7d/x/T/pytest-of-u/pytest-3/popen-gw0/data-1"
		sharedDir = "/var/folders/7d/x/T/hq-pytest-postgres-abc/pytest-postgresql-shared/data-1"
	)
	start := time.Now().Add(-time.Hour)
	child := func(title string) proc.Proc {
		return proc.Proc{PID: 601, PPID: 600, Name: "postgres", Cmdline: title, Created: start}
	}
	pytest := func(age time.Duration, stopped bool) proc.Proc {
		return proc.Proc{
			PID: 700, PPID: 1, Name: "python3.12", Cmdline: "python /r/.venv/bin/pytest -q",
			Created: start.Add(-age), Stopped: stopped,
		}
	}
	tests := []struct {
		name   string
		dir    string
		mode   config.Mode
		others []proc.Proc
		want   int
	}{
		{name: "orphaned", dir: runDir, others: []proc.Proc{child("postgres: checkpointer  ")}, want: 1},
		{name: "shared cluster", dir: sharedDir, want: 1},
		{name: "newer pytest owns nothing", dir: runDir, others: []proc.Proc{pytest(-time.Minute, false)}, want: 1},
		{name: "client", dir: runDir, others: []proc.Proc{child("postgres: postgres db 127.0.0.1(5) idle")}},
		{name: "pytest alive", dir: runDir, others: []proc.Proc{pytest(time.Minute, false)}},
		{name: "pytest paused", dir: runDir, others: []proc.Proc{pytest(time.Minute, true)}},
		{name: "repo data dir", dir: "/Users/u/Developer/r/pytest-of-u/pytest-3/data"},
		{name: "temp but not pytest", dir: "/private/tmp/pgdata"},
		{name: "observe", dir: runDir, mode: config.ModeObserve},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := proc.Proc{
				PID: 600, PPID: 1, Name: "postgres", Cmdline: "/b/postgres -D " + tt.dir, Created: start,
			}
			h := newHarnessCfg(t, append([]proc.Proc{server}, tt.others...), 70, func(c *guard.Config) {
				if tt.mode != "" {
					c.Mode = tt.mode
				}
			})
			h.guard.Tick()
			if len(h.sys.calls) != 0 {
				t.Fatalf("signaled inside the grace period: %+v", h.sys.calls)
			}
			for range 2 {
				*h.now = h.now.Add(11 * time.Minute)
				h.guard.Tick()
			}
			if len(h.sys.calls) != tt.want || countSig(h.sys.calls, syscall.SIGINT) != tt.want {
				t.Errorf("calls = %+v, want %d SIGINT", h.sys.calls, tt.want)
			}
		})
	}
}
