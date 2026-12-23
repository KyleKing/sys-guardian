package guard

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kyleking/sys-guardian/internal/config"
	"github.com/kyleking/sys-guardian/internal/journal"
	"github.com/kyleking/sys-guardian/internal/proc"
	"github.com/kyleking/sys-guardian/internal/score"
)

// How long a test Postgres must look abandoned before it is stopped.
const leftoverGrace = 10 * time.Minute

// testDataDir matches only data directories a test run made under a temp root.
var testDataDir = regexp.MustCompile(
	`^(/private)?(/var/folders|/tmp)/([^/]+/)*?(pytest-of-[^/]+/pytest-\d+|hq-pytest-postgres-[^/]+)/`)

type leftover struct {
	created time.Time
	since   time.Time
	stopped bool
}

// Not tree signals: pg_ctl detaches a test server from the pytest tree.
func (g *Guard) reapPostgres(procs []proc.Proc, now time.Time) {
	seen := map[int32]*leftover{}
	for _, p := range procs {
		dir, ok := testPostmaster(p)
		if !ok || hasClient(p.PID, procs) || hasTestRunner(p.Created, procs) {
			continue
		}
		l := g.leftovers[p.PID]
		if l == nil || !l.created.Equal(p.Created) {
			l = &leftover{created: p.Created, since: now}
		}
		seen[p.PID] = l
		if l.stopped || now.Sub(l.since) < leftoverGrace {
			continue
		}
		l.stopped = true
		g.stopPostgres(p, dir, now)
	}
	g.leftovers = seen
}

// SIGINT is a fast shutdown; SIGKILL would leak the shared memory segment.
func (g *Guard) stopPostgres(p proc.Proc, dir string, now time.Time) {
	ev := journal.Event{
		Time: now, Kind: journal.KindAction, Action: "reap", PID: p.PID, Name: p.Name,
		Footprint: p.Footprint, Dry: g.cfg.Mode == config.ModeObserve,
		Msg: fmt.Sprintf("leftover test postgres: no parent, client, or owning pytest for %s; datadir=%s",
			leftoverGrace, dir),
	}
	if !ev.Dry {
		if err := g.sys.Signal(p.PID, syscall.SIGINT); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return
			}
			ev.Msg = err.Error() + "; " + ev.Msg
		}
	}
	g.journal.Log(ev)
}

func testPostmaster(p proc.Proc) (string, bool) {
	if p.PPID != 1 || p.Stopped || len(p.Args) == 0 || filepath.Base(p.Args[0]) != "postgres" {
		return "", false
	}
	i := slices.Index(p.Args, "-D")
	if i < 0 || i+1 >= len(p.Args) {
		return "", false
	}
	dir := filepath.Clean(p.Args[i+1])

	return dir, testDataDir.MatchString(dir)
}

// Any child it cannot name counts as a client.
func hasClient(postmaster int32, procs []proc.Proc) bool {
	return slices.ContainsFunc(procs, func(p proc.Proc) bool {
		return p.PPID == postmaster && !isAuxiliary(p.Cmdline)
	})
}

func isAuxiliary(title string) bool {
	role, ok := strings.CutPrefix(strings.TrimSpace(title), "postgres: ")
	switch role {
	case "autovacuum launcher", "background writer", "checkpointer", "logger",
		"logical replication launcher", "stats collector", "walwriter":
		return ok
	}

	return ok && (strings.HasPrefix(role, "autovacuum worker") || strings.HasPrefix(role, "io worker"))
}

// Only a pytest at least as old as the server can have started it.
func hasTestRunner(created time.Time, procs []proc.Proc) bool {
	return slices.ContainsFunc(procs, func(p proc.Proc) bool {
		return !p.Created.After(created) && score.RunsPytest(p)
	})
}
