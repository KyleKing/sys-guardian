// Package guard evaluates memory pressure each tick and pauses, resumes, or
// kills the worst offender before the machine wedges.
package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kyleking/sys-guardian/internal/config"
	"github.com/kyleking/sys-guardian/internal/journal"
	"github.com/kyleking/sys-guardian/internal/mem"
	"github.com/kyleking/sys-guardian/internal/proc"
	"github.com/kyleking/sys-guardian/internal/score"
)

const (
	topN           = 5
	verbStop       = "stop"
	verbWouldStop  = "would_stop"
	dirPerm        = 0o750
	filePerm       = 0o600
	gibShift       = 30
	killedCooldown = 5 * time.Minute
	// Escalation needs the level below warn this long, unbroken.
	lowHold = 30 * time.Second
)

// Sys is the boundary the guard acts through; tests substitute a fake.
type Sys interface {
	Memory() (mem.Status, error)
	Processes() ([]proc.Proc, error)
	Signal(pid int32, sig syscall.Signal) error
	// Terminal writes to the pane where pid leads the foreground job.
	Terminal(pid int32) (func(string) error, bool)
}

// keysOff drops the keyboard and mouse modes a stopped full-screen program
// leaves on, which otherwise turn ctrl+c and ctrl+d into escape codes.
const keysOff = "\x1b[=0;1u\x1b[>4m\x1b[?1000;1002;1003;1004;1006;2004l\x1b[?25h\x1b[0m"

// Config tunes the intervention ladder.
type Config struct {
	Mode          config.Mode
	PausedFile    string
	WarnLevel     int
	CriticalLevel int
	ResumeLevel   int
	ResumeTicks   int
	TermAfter     time.Duration
	KillAfter     time.Duration
	MemFloorBytes uint64
	// SwapSpikeBytes treats swap growing this much between ticks as warn-level
	// pressure; memorystatus_level lags fast leaks on macOS. Zero disables it.
	SwapSpikeBytes uint64
	// SwapGrowthBytes is the per-tick swap growth that counts as the storm
	// still running; spike-held victims escalate only while it holds.
	// Zero disables it.
	SwapGrowthBytes uint64
	// SpikeHold keeps a swap spike counting as pressure for this long after
	// the last spike (renewed by continued growth), so its victims are not
	// resumed mid-storm. Zero disables it.
	SpikeHold time.Duration
	// HogBytes pauses a disposable process over this footprint even when the system
	// is healthy; a slow leak otherwise never trips the pressure triggers.
	// It stays frozen until real pressure escalates it like any held victim.
	// Zero disables it.
	HogBytes uint64
	// CPUBurnPct and CPUBurnFor pause a disposable process sustaining more
	// than this %CPU for this long even when memory is healthy.
	// Either zero disables it.
	CPUBurnPct float64
	CPUBurnFor time.Duration
	// LoadPerCore pauses the top CPU consumer when load1 per core stays above
	// this for LoadFor; a distributed storm never trips per-process burn.
	// Zero disables it.
	LoadPerCore float64
	LoadFor     time.Duration
	// LoadResumePerCore clears the storm once load1 per core drops below it.
	// Zero uses half of LoadPerCore.
	LoadResumePerCore float64
	// NumCores divides load1 into a per-core figure; zero uses runtime.NumCPU.
	NumCores int
	// MinPause is the shortest time a victim stays stopped; a recovery faster
	// than this reads as flapping, not relief. Zero disables it.
	MinPause     time.Duration
	PollHealthy  time.Duration
	PollWarn     time.Duration
	PollCritical time.Duration
}

type held struct {
	say       func(string) error
	created   time.Time
	stoppedAt time.Time
	termAt    time.Time
	name      string
	parent    string
	cmdline   string
	tree      []int32
	footprint uint64
	hog       bool
}

type pausedRecord struct {
	Created   time.Time `json:"created"`
	StoppedAt time.Time `json:"stopped_at"`
	Name      string    `json:"name"`
	Parent    string    `json:"parent,omitempty"`
	Cmdline   string    `json:"cmdline,omitempty"`
	Footprint uint64    `json:"footprint"`
	PID       int32     `json:"pid"`
	Hog       bool      `json:"hog,omitempty"`
}

// Option customizes a Guard; tests use these to inject a clock.
type Option func(*Guard)

// WithNow overrides the wall clock.
func WithNow(now func() time.Time) Option {
	return func(g *Guard) { g.now = now }
}

// Guard runs the evaluate/act loop.
type Guard struct {
	sys        Sys
	scorer     *score.Scorer
	journal    *journal.Writer
	notify     func(title, sub, body string)
	alert      func(title, body string)
	held       map[int32]*held
	blocked    map[int32]bool
	killed     map[string]time.Time
	burnSince  map[int32]time.Time
	leftovers  map[int32]*leftover
	now        func() time.Time
	lastSpike  time.Time
	lowSince   time.Time
	loadSince  time.Time
	cfg        Config
	healthy    int
	prevSwap   uint64
	loadActive bool
}

// New builds a guard and, in protect mode, re-adopts processes a previous run
// paused but never resumed.
func New(cfg Config, sys Sys, sc *score.Scorer, jw *journal.Writer,
	notify func(title, sub, body string), alert func(title, body string),
	opts ...Option,
) *Guard {
	if notify == nil {
		notify = func(string, string, string) {}
	}
	if alert == nil {
		alert = func(title, body string) { notify(title, "", body) }
	}
	g := &Guard{
		cfg:       cfg,
		sys:       sys,
		scorer:    sc,
		journal:   jw,
		notify:    notify,
		alert:     alert,
		held:      map[int32]*held{},
		blocked:   map[int32]bool{},
		killed:    map[string]time.Time{},
		burnSince: map[int32]time.Time{},
		now:       time.Now,
	}
	for _, opt := range opts {
		opt(g)
	}
	g.adopt()

	return g
}

// Run ticks until ctx is canceled, adapting the poll interval to pressure.
// On exit it resumes everything it paused: a frozen process outliving the
// daemon is a worse outcome than the leak it was stopped for.
func (g *Guard) Run(ctx context.Context) error {
	defer g.resumeAll(nil, 0)

	for {
		interval := g.Tick()
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// Held names the victims currently paused, keyed by PID.
func (g *Guard) Held() map[int32]string {
	out := make(map[int32]string, len(g.held))
	for pid, h := range g.held {
		out[pid] = h.name
	}

	return out
}

// Tick runs one evaluate/act pass and returns the next poll interval.
func (g *Guard) Tick() time.Duration {
	st, err := g.sys.Memory()
	if err != nil {
		slog.Warn("memory read failed", "err", err)
		return g.cfg.PollWarn
	}
	procs, err := g.sys.Processes()
	if err != nil {
		slog.Warn("process list failed", "err", err)
		return g.cfg.PollWarn
	}
	now := g.now()
	for key, t := range g.killed {
		if now.Sub(t) >= killedCooldown {
			delete(g.killed, key)
		}
	}
	g.scorer.Observe(procs, now)
	g.trackBurn(procs, now)
	g.trackLoad(st, now)
	g.dropDead(procs)
	g.reapPostgres(procs, now)

	var swapDelta uint64
	if g.prevSwap > 0 && st.SwapUsed > g.prevSwap {
		swapDelta = st.SwapUsed - g.prevSwap
	}
	g.prevSwap = st.SwapUsed
	spikeNow, growing := g.swapSignals(swapDelta, now)
	low := st.Level < g.cfg.WarnLevel
	sustained := g.trackLow(low, now)
	pressured := low || g.inSpikeWindow(now) || g.loadActive
	g.journalSnapshot(st, procs, now, swapDelta)
	g.maybeResume(st, procs, now, pressured)

	g.escalate(now, procs, sustained, growing && g.inSpikeWindow(now))
	if low || spikeNow {
		g.maybePause(st, procs, now, spikeNow)
	} else if !g.maybePauseHog(st, procs, now) {
		if !g.maybePauseBurn(st, procs, now) {
			g.maybePauseLoad(st, procs, now)
		}
	}

	return g.intervalFor(st, pressured)
}

func (g *Guard) intervalFor(st mem.Status, pressured bool) time.Duration {
	switch {
	case st.Level < g.cfg.CriticalLevel:
		return g.cfg.PollCritical
	case len(g.held) > 0 || pressured:
		return g.cfg.PollWarn
	default:
		return g.cfg.PollHealthy
	}
}

// trackLow reports whether the level has been below warn for lowHold.
func (g *Guard) trackLow(low bool, now time.Time) bool {
	if !low {
		g.lowSince = time.Time{}
		return false
	}
	if g.lowSince.IsZero() {
		g.lowSince = now
	}

	return now.Sub(g.lowSince) >= lowHold
}

// swapSignals classifies this tick's swap delta. A spike opens (or renews)
// the pressure window; growth renews it only while one is already open.
func (g *Guard) swapSignals(swapDelta uint64, now time.Time) (bool, bool) {
	spikeNow := g.cfg.SwapSpikeBytes > 0 && swapDelta >= g.cfg.SwapSpikeBytes
	growing := g.cfg.SwapGrowthBytes > 0 && swapDelta >= g.cfg.SwapGrowthBytes
	if spikeNow || (growing && g.inSpikeWindow(now)) {
		g.lastSpike = now
	}

	return spikeNow, growing
}

// minStormCPU keeps the load trigger from pausing noise: a victim tree must
// burn at least a core for a stop to relieve anything.
const minStormCPU = 100.0

// descendShare descends the victim to the deepest node still owning this
// share of the burn — the spawn point, not the shell above it.
const descendShare = 0.5

// maxStormHeld bounds the trees frozen by the load trigger: pauses land one
// per tick, and past this many frozen trees more stops relieve nothing.
const maxStormHeld = 8

// resumeRatio places the default load-resume threshold at half the trigger,
// leaving a hysteresis band between storming and calm.
const resumeRatio = 0.5

// trackLoad maintains the storm flag: load1 per core sustained over
// LoadPerCore for LoadFor activates it, and it stays active until the load
// falls under LoadResumePerCore. The band between them is hysteresis.
func (g *Guard) trackLoad(st mem.Status, now time.Time) {
	if g.cfg.LoadPerCore <= 0 {
		return
	}
	resume := g.loadResumePerCore()
	switch perCore := st.Load1 / float64(g.cores()); {
	case perCore >= g.cfg.LoadPerCore:
		if g.loadSince.IsZero() {
			g.loadSince = now
		}
		if now.Sub(g.loadSince) >= g.cfg.LoadFor {
			g.loadActive = true
		}
	case perCore < resume:
		g.loadSince = time.Time{}
		g.loadActive = false
	default:
		g.loadSince = time.Time{}
	}
}

func (g *Guard) loadResumePerCore() float64 {
	if g.cfg.LoadResumePerCore > 0 {
		return g.cfg.LoadResumePerCore
	}

	return g.cfg.LoadPerCore * resumeRatio
}

func (g *Guard) loadCalm(st mem.Status) bool {
	return g.cfg.LoadPerCore <= 0 || st.Load1/float64(g.cores()) < g.loadResumePerCore()
}

func (g *Guard) cores() int {
	if g.cfg.NumCores > 0 {
		return g.cfg.NumCores
	}

	return runtime.NumCPU()
}

// resumeBatch caps the trees released per resume pass: waking every victim at
// once restarts the storm that froze them.
const resumeBatch = 4

// maybeResume counts unpressured healthy reads, with load calm, and releases
// held victims a batch at a time once enough land in a row.
func (g *Guard) maybeResume(st mem.Status, procs []proc.Proc, now time.Time, pressured bool) {
	if st.Level >= g.cfg.ResumeLevel && !pressured && g.loadCalm(st) {
		g.healthy++
	} else {
		g.healthy = 0
	}
	if len(g.held) > 0 && g.healthy >= g.cfg.ResumeTicks {
		g.resumeAll(g.keepPaused(procs, now), resumeBatch)
	}
}

// inSpikeWindow reports whether a swap spike (or the growth continuing one)
// is still fresh enough to count as pressure.
func (g *Guard) inSpikeWindow(now time.Time) bool {
	return g.cfg.SpikeHold > 0 && now.Sub(g.lastSpike) < g.cfg.SpikeHold
}

// keepPaused returns held victims that must stay stopped on a resume pass:
// hogs still over their ceiling plus anything younger than MinPause.
func (g *Guard) keepPaused(procs []proc.Proc, now time.Time) map[int32]bool {
	keep := g.stillOverCap(procs)
	for pid, h := range g.held {
		if now.Sub(h.stoppedAt) < g.cfg.MinPause {
			if keep == nil {
				keep = map[int32]bool{}
			}
			keep[pid] = true
		}
	}

	return keep
}

// trackBurn maintains when each process first crossed the CPU burn
// threshold; the timer resets the tick a process cools off or exits.
func (g *Guard) trackBurn(procs []proc.Proc, now time.Time) {
	if g.cfg.CPUBurnPct <= 0 {
		return
	}
	burning := make(map[int32]bool, len(g.burnSince))
	for _, p := range procs {
		if cpu, ok := g.scorer.RecentCPU(p, now); ok && cpu > g.cfg.CPUBurnPct {
			burning[p.PID] = true
			if _, seen := g.burnSince[p.PID]; !seen {
				g.burnSince[p.PID] = now
			}
		}
	}
	for pid := range g.burnSince {
		if !burning[pid] {
			delete(g.burnSince, pid)
		}
	}
}

// escalate advances held victims along pause -> TERM -> KILL while pressure
// persists: a sustained low memory level, or swap still growing inside a spike
// window.
// Between warn and resume they stay paused, untouched — a frozen process
// frees almost nothing, so nothing dies while pressure is clean.
func (g *Guard) escalate(now time.Time, procs []proc.Proc, low, growing bool) {
	byPID := make(map[int32]proc.Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	for pid, h := range g.held {
		if !low && !growing {
			continue
		}
		if now.Sub(h.stoppedAt) < g.cfg.TermAfter {
			continue
		}
		reason := "pressure stayed below warn"
		if !low {
			reason = "swap kept growing"
		}
		if h.termAt.IsZero() {
			h.termAt = now
			g.signalTree(h, syscall.SIGTERM, "term")
			// A stopped process cannot run its TERM handler.
			g.signalTree(h, syscall.SIGCONT, "cont")
			g.journal.Log(journal.Event{
				Time: now, Kind: journal.KindAction, Action: "term",
				PID: pid, Name: h.name, Footprint: h.footprint, Msg: h.detail(reason, now),
			})

			continue
		}
		if now.Sub(h.termAt) >= g.cfg.KillAfter {
			g.signalTree(h, syscall.SIGKILL, "kill")
			detail := h.detail(reason, now)
			g.journal.Log(journal.Event{
				Time: now, Kind: journal.KindAction, Action: "kill",
				PID: pid, Name: h.name, Footprint: h.footprint, Msg: detail,
			})
			g.alert("sys-guardian", fmt.Sprintf("killed %s (%s)\n%s",
				h.name, gib(h.footprint), strings.ReplaceAll(detail, "; ", "\n")))
			for _, tpid := range h.tree {
				if p, ok := byPID[tpid]; ok {
					g.killed[keyOf(p)] = now
				}
			}
			delete(g.held, pid)
		}
	}
	g.savePaused()
}

// keyOf identifies a victim across respawns: a re-launched process has a new
// PID but the same name and command line, so the kill cooldown still applies.
func keyOf(p proc.Proc) string {
	return p.Name + "\x00" + p.Cmdline
}

// stillOverCap returns held hogs whose footprint still exceeds the ceiling; they
// stay paused through recovery rather than re-admitted while still huge.
func (g *Guard) stillOverCap(procs []proc.Proc) map[int32]bool {
	if len(g.held) == 0 || g.cfg.HogBytes == 0 {
		return nil
	}
	sizes := make(map[int32]uint64, len(procs))
	for _, p := range procs {
		sizes[p.PID] = p.Footprint
	}
	keep := map[int32]bool{}
	for pid, h := range g.held {
		if h.hog && sizes[pid] >= g.cfg.HogBytes {
			keep[pid] = true
		}
	}

	return keep
}

// dryVerb renders the action journal verb for the current mode.
func (g *Guard) dryVerb() (string, bool) {
	if g.cfg.Mode == config.ModeObserve {
		return verbWouldStop, true
	}

	return verbStop, false
}

// maybePause picks the single worst offender and SIGSTOPs it with its tree.
func (g *Guard) maybePause(st mem.Status, procs []proc.Proc, now time.Time, spikeNow bool) {
	victim, top := g.pickVictim(st, procs)
	verb, dry := g.dryVerb()
	ev := journal.Event{Time: now, Kind: journal.KindDecision, Level: st.Level, Dry: dry, Top: top}
	if spikeNow && st.Level >= g.cfg.WarnLevel {
		ev.Msg = "trigger=swap_spike"
	}
	if victim != nil {
		ev.Action = verb
		ev.PID = victim.p.PID
		ev.Name = victim.p.Name
		ev.Footprint = victim.mem
	}
	g.journal.Log(ev)

	if victim == nil {
		return
	}
	sub := fmt.Sprintf("paused %s — memory pressure", victim.p.Name)
	body := fmt.Sprintf("using %s · %d%% free\nresumes when clear",
		gib(victim.mem), st.Level)
	g.pauseTree(victim, procs, now, false, sub, body)
}

// maybePauseHog freezes a disposable process over the memory ceiling while the
// system is otherwise healthy. Reports whether a victim was paused.
func (g *Guard) maybePauseHog(st mem.Status, procs []proc.Proc, now time.Time) bool {
	if g.cfg.HogBytes == 0 {
		return false
	}
	victim, top := g.pickDisposable(procs, now, func(p proc.Proc) bool {
		return p.Footprint >= g.cfg.HogBytes
	})
	if victim == nil {
		return false
	}
	verb, dry := g.dryVerb()
	g.journal.Log(journal.Event{
		Time: now, Kind: journal.KindDecision, Level: st.Level, Dry: dry, Top: top,
		Action: verb, PID: victim.p.PID, Name: victim.p.Name, Footprint: victim.p.Footprint,
		Msg: "trigger=hog_ceiling",
	})
	sub := fmt.Sprintf("paused %s — over the process ceiling", victim.p.Name)
	body := fmt.Sprintf("using %s\nheld until back under the ceiling", gib(victim.p.Footprint))
	g.pauseTree(victim, procs, now, true, sub, body)

	return true
}

// maybePauseBurn freezes a disposable process that has sustained the CPU
// burn threshold for CPUBurnFor while the system is otherwise healthy.
// Reports whether a victim was paused.
func (g *Guard) maybePauseBurn(st mem.Status, procs []proc.Proc, now time.Time) bool {
	if g.cfg.CPUBurnPct <= 0 || g.cfg.CPUBurnFor <= 0 {
		return false
	}
	victim, top := g.pickDisposable(procs, now, func(p proc.Proc) bool {
		since, ok := g.burnSince[p.PID]
		return ok && now.Sub(since) >= g.cfg.CPUBurnFor
	})
	if victim == nil {
		return false
	}
	verb, dry := g.dryVerb()
	cpu, _ := g.scorer.RecentCPU(victim.p, now)
	g.journal.Log(journal.Event{
		Time: now, Kind: journal.KindDecision, Level: st.Level, Dry: dry, Top: top,
		Action: verb, PID: victim.p.PID, Name: victim.p.Name, Footprint: victim.p.Footprint,
		Msg: fmt.Sprintf("trigger=cpu_burn cpu=%d%%", int(cpu)),
	})
	sub := fmt.Sprintf("paused %s — sustained CPU burn", victim.p.Name)
	body := fmt.Sprintf("~%.0f%% CPU for %s\nresumes when clear", cpu, g.cfg.CPUBurnFor)
	g.pauseTree(victim, procs, now, false, sub, body)

	return true
}

// maybePauseLoad freezes the biggest CPU burner once a system load storm has
// been sustained. SIGSTOP alone relieves it — these victims escalate only
// under real memory pressure like any other held process.
// Reports whether a victim was paused.
func (g *Guard) maybePauseLoad(st mem.Status, procs []proc.Proc, now time.Time) bool {
	if !g.loadActive || len(g.held) >= maxStormHeld {
		return false
	}
	victim, top := g.pickByCPU(procs, now)
	if victim == nil {
		return false
	}
	verb, dry := g.dryVerb()
	g.journal.Log(journal.Event{
		Time: now, Kind: journal.KindDecision, Level: st.Level, Dry: dry, Top: top,
		Action: verb, PID: victim.p.PID, Name: victim.p.Name, Footprint: victim.p.Footprint,
		Msg: fmt.Sprintf("trigger=system_load cpu=%d%%", int(victim.score)),
	})
	sub := fmt.Sprintf("paused %s — load storm", victim.p.Name)
	evidence := fmt.Sprintf("burning ~%.0f%% CPU", victim.score)
	if n := len(treeOf(victim.p.PID, procs)); n > 1 {
		evidence = fmt.Sprintf("tree burning ~%.0f%% CPU across %d procs", victim.score, n)
	}
	body := evidence + "\nresumes when the storm clears"
	g.pauseTree(victim, procs, now, false, sub, body)

	return true
}

// pauseTree holds the victim, SIGSTOPs its tree, and persists; only the
// first pause of a quiet period notifies — a storm drains on the journal,
// not as stacked banners. A failed stop drops the victim rather than
// tracking it as held.
func (g *Guard) pauseTree(victim *scored, procs []proc.Proc, now time.Time,
	hog bool, sub, body string,
) {
	h := &held{
		name: victim.p.Name, footprint: victim.mem, created: victim.p.Created,
		parent: parentName(victim.p.PPID, procs), cmdline: victim.p.Cmdline,
		stoppedAt: now, tree: treeOf(victim.p.PID, procs), hog: hog,
	}
	g.held[victim.p.PID] = h
	if g.cfg.Mode == config.ModeProtect {
		h.say, _ = g.sys.Terminal(victim.p.PID)
	}
	g.signalTree(h, syscall.SIGSTOP, "stop")
	if g.blocked[victim.p.PID] {
		delete(g.held, victim.p.PID)
		return
	}
	g.tell(h, victim.p.PID, keysOff+"\r\nsys-guardian paused "+h.name+
		" to free memory. Nothing is lost: type fg to bring it back.\r\n")
	if len(g.held) == 1 {
		g.notify("sys-guardian", sub, body)
	}
	g.savePaused()
}

type scored struct {
	reasons []string
	p       proc.Proc
	mem     uint64
	score   float64
}

// detail renders the diagnostic line shared by the journal and kill alerts:
// trigger reason, what spawned the process, its age, and the command tail.
func (h *held) detail(reason string, now time.Time) string {
	d := reason
	if h.parent != "" {
		d += "; parent=" + h.parent
	}
	if !h.created.IsZero() {
		d += "; age=" + now.Sub(h.created).Truncate(time.Second).String()
	}
	if h.cmdline != "" {
		d += "; cmd=" + tailOf(h.cmdline)
	}

	return d
}

func parentName(ppid int32, procs []proc.Proc) string {
	for _, p := range procs {
		if p.PID == ppid {
			return p.Name
		}
	}

	return ""
}

const cmdTail = 140

// tailOf keeps the end of a command line: the script path and project args
// that identify which job it was, not the leading interpreter boilerplate.
func tailOf(cmdline string) string {
	if len(cmdline) <= cmdTail {
		return cmdline
	}

	return "…" + cmdline[len(cmdline)-cmdTail:]
}

func (g *Guard) heldPIDs() map[int32]bool {
	heldSet := map[int32]bool{}
	for _, h := range g.held {
		for _, pid := range h.tree {
			heldSet[pid] = true
		}
	}

	return heldSet
}

func topCandidates(cands []scored) []journal.Candidate {
	top := make([]journal.Candidate, 0, topN)
	for i := range cands[:min(len(cands), topN)] {
		c := &cands[i]
		top = append(top, journal.Candidate{
			PID: c.p.PID, Name: c.p.Name,
			Footprint: c.p.Footprint, Score: c.score, Reason: strings.Join(c.reasons, " "),
		})
	}

	return top
}

// pickVictim returns the best memory victim plus the top-N leaderboard for the
// journal.
func (g *Guard) pickVictim(st mem.Status, procs []proc.Proc) (*scored, []journal.Candidate) {
	heldSet := g.heldPIDs()
	eligible := func(p proc.Proc) bool {
		return g.baseEligible(heldSet, p) &&
			(st.Level < g.cfg.CriticalLevel || g.scorer.TierOf(p) != score.TierLastResort)
	}
	ranked := Rank(g.scorer, procs, eligible, g.cfg.MemFloorBytes, g.now())
	if len(ranked) == 0 {
		return nil, ranked
	}
	byPID := make(map[int32]proc.Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	cands := make(map[int32]journal.Candidate, len(ranked))
	weights := make(map[int32]float64, len(ranked))
	for _, c := range ranked {
		cands[c.PID] = c
		weights[c.PID] = c.Score
	}
	ranks := func(p proc.Proc) bool {
		_, ok := cands[p.PID]
		return ok
	}
	best := cands[descend(procs, weights, ranks, byPID[ranked[0].PID]).PID]

	return &scored{p: byPID[best.PID], mem: best.Footprint, score: best.Score},
		ranked[:min(len(ranked), topN)]
}

// pickDisposable scores disposable processes that satisfy eligible; only
// they are eligible while the system is healthy.
func (g *Guard) pickDisposable(procs []proc.Proc, now time.Time,
	eligible func(proc.Proc) bool,
) (*scored, []journal.Candidate) {
	heldSet := g.heldPIDs()
	cands := make([]scored, 0, len(procs))
	for _, p := range procs {
		if !g.baseEligible(heldSet, p) || p.Footprint < g.cfg.MemFloorBytes ||
			!eligible(p) {
			continue
		}
		if g.scorer.TierOf(p) != score.TierDisposable {
			continue
		}
		s, reasons := g.scorer.Score(p, now)
		if s < 0 {
			continue
		}
		cands = append(cands, scored{p: p, mem: p.Footprint, score: s, reasons: reasons})
	}
	slices.SortFunc(cands, func(a, b scored) int {
		return cmp.Compare(b.score, a.score)
	})

	top := topCandidates(cands)
	if len(cands) == 0 {
		return nil, top
	}

	return &cands[0], top
}

// pickByCPU scores each candidate by the CPU burned across its whole tree and
// returns the deepest node still owning most of that burn (the spawn point).
func (g *Guard) pickByCPU(procs []proc.Proc, now time.Time) (*scored, []journal.Candidate) {
	heldSet := g.heldPIDs()
	eligible := func(p proc.Proc) bool {
		return g.stormEligible(heldSet, p)
	}
	byPID := make(map[int32]proc.Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	stormCPU := g.stormCPUs(procs, byPID, eligible, now)

	cands := make([]scored, 0, len(procs))
	for _, p := range procs {
		if eligible(p) && stormCPU[p.PID] >= minStormCPU {
			cands = append(cands, stormScored(p, stormCPU[p.PID]))
		}
	}
	slices.SortFunc(cands, func(a, b scored) int {
		return cmp.Compare(b.score, a.score)
	})

	top := topCandidates(cands)
	if len(cands) == 0 {
		return nil, top
	}
	spawn := descend(procs, stormCPU, eligible, cands[0].p)
	victim := stormScored(spawn, stormCPU[spawn.PID])

	return &victim, top
}

// baseEligible holds the exclusions every victim pick shares: already held,
// unsignalable, or inside the kill cooldown.
func (g *Guard) baseEligible(heldSet map[int32]bool, p proc.Proc) bool {
	return !heldSet[p.PID] && !g.blocked[p.PID] && g.killed[keyOf(p)].IsZero()
}

// stormEligible adds the tier gate for load victims: only disposable or
// neutral processes may be paused for a system storm.
func (g *Guard) stormEligible(heldSet map[int32]bool, p proc.Proc) bool {
	if !g.baseEligible(heldSet, p) {
		return false
	}
	tier := g.scorer.TierOf(p)

	return tier == score.TierDisposable || tier == score.TierNeutral
}

// stormCPUs credits each eligible process's burn up its ancestor chain while
// every node on the path stays eligible — an ineligible parent is a boundary.
func (g *Guard) stormCPUs(procs []proc.Proc, byPID map[int32]proc.Proc,
	eligible func(proc.Proc) bool, now time.Time,
) map[int32]float64 {
	stormCPU := make(map[int32]float64, len(procs))
	for _, p := range procs {
		cpu, _ := g.scorer.RecentCPU(p, now)
		stormCPU[p.PID] += cpu
		if !eligible(p) {
			continue
		}
		pp := p.PPID
		for range procs {
			a, ok := byPID[pp]
			if !ok || !eligible(a) {
				break
			}
			stormCPU[pp] += cpu
			pp = a.PPID
		}
	}

	return stormCPU
}

// descend walks down from start while one eligible child still owns
// descendShare of the tree's weight, so the victim is the narrowest such tree.
func descend(procs []proc.Proc, weights map[int32]float64,
	eligible func(proc.Proc) bool, start proc.Proc,
) proc.Proc {
	victim := start
	for range procs {
		next := -1
		for i, p := range procs {
			if p.PPID != victim.PID || !eligible(p) ||
				weights[p.PID] < descendShare*weights[victim.PID] {
				continue
			}
			if next < 0 || weights[p.PID] > weights[procs[next].PID] {
				next = i
			}
		}
		if next < 0 {
			break
		}
		victim = procs[next]
	}

	return victim
}

func stormScored(p proc.Proc, cpu float64) scored {
	return scored{
		p: p, mem: p.Footprint, score: cpu,
		reasons: []string{fmt.Sprintf("tree_cpu=%d%%", int(cpu))},
	}
}

// signal sends sig, or only records it in observe mode. EPERM marks the PID
// unkillable for the rest of the run.
func (g *Guard) signal(pid int32, sig syscall.Signal, act, name string) {
	if g.cfg.Mode == config.ModeObserve {
		g.journal.Log(journal.Event{
			Time: g.now(), Kind: journal.KindAction, Action: act,
			PID: pid, Name: name, Dry: true,
		})

		return
	}
	if err := g.sys.Signal(pid, sig); err != nil {
		if errors.Is(err, syscall.EPERM) {
			g.blocked[pid] = true
		}
		if !errors.Is(err, syscall.ESRCH) {
			g.journal.Log(journal.Event{
				Time: g.now(), Kind: journal.KindAction, Action: act,
				PID: pid, Name: name, Msg: err.Error(),
			})
		}

		return
	}
	g.journal.Log(journal.Event{Time: g.now(), Kind: journal.KindAction, Action: act, PID: pid, Name: name})
}

// signalTree stops parent-first so it cannot fork during the walk, but terms
// and kills deepest-first so children are not orphaned into launchd.
func (g *Guard) signalTree(h *held, sig syscall.Signal, act string) {
	order := h.tree
	if sig != syscall.SIGSTOP {
		order = slices.Clone(h.tree)
		slices.Reverse(order)
	}
	for _, pid := range order {
		g.signal(pid, sig, act, h.name)
	}
}

// resumeAll SIGCONTs held trees except those in keep, at most limit of them
// (zero means all), and clears their state. Run passes nil and zero: nothing
// stays frozen when the daemon exits.
func (g *Guard) resumeAll(keep map[int32]bool, limit int) {
	if len(g.held) == 0 {
		return
	}
	names := make([]string, 0, len(g.held))
	for pid, h := range g.held {
		if keep[pid] {
			continue
		}
		if limit > 0 && len(names) >= limit {
			break
		}
		for _, tpid := range h.tree {
			g.signal(tpid, syscall.SIGCONT, "cont", h.name)
		}
		g.tell(h, pid, "\r\nsys-guardian: memory is free again. Type fg to return to "+h.name+".\r\n")
		names = append(names, fmt.Sprintf("%s(%d)", h.name, pid))
		delete(g.held, pid)
	}
	if len(names) == 0 {
		return
	}
	g.healthy = 0
	g.journal.Log(journal.Event{Time: g.now(), Kind: journal.KindResume, Msg: strings.Join(names, ", ")})
	g.notify("sys-guardian", fmt.Sprintf("resumed %d", len(names)), strings.Join(names, ", "))
	g.savePaused()
}

func (g *Guard) tell(h *held, pid int32, text string) {
	if h.say == nil {
		return
	}
	if err := h.say(text); err != nil {
		g.journal.Log(journal.Event{
			Time: g.now(), Kind: journal.KindAction, Action: "tell",
			PID: pid, Name: h.name, Msg: err.Error(),
		})
	}
}

// dropDead forgets held entries whose whole tree has exited.
func (g *Guard) dropDead(procs []proc.Proc) {
	alive := make(map[int32]bool, len(procs))
	for _, p := range procs {
		alive[p.PID] = true
	}
	for pid, h := range g.held {
		if alive[pid] {
			continue
		}
		someAlive := false
		for _, t := range h.tree {
			if alive[t] {
				someAlive = true
				break
			}
		}
		if !someAlive {
			g.journal.Log(journal.Event{
				Time: g.now(), Kind: journal.KindAction, Action: "exited",
				PID: pid, Name: h.name,
			})
			delete(g.held, pid)
		}
	}
}

// journalSnapshot records pressure and the largest processes every tick, so
// observe mode accumulates real data for tuning.
func (g *Guard) journalSnapshot(st mem.Status, procs []proc.Proc, now time.Time, swapDelta uint64) {
	sorted := slices.Clone(procs)
	slices.SortFunc(sorted, func(a, b proc.Proc) int {
		return cmp.Compare(b.Footprint, a.Footprint)
	})
	top := make([]journal.Candidate, 0, topN)
	for i, p := range sorted {
		if i >= topN {
			break
		}
		top = append(top, journal.Candidate{PID: p.PID, Name: p.Name, Footprint: p.Footprint})
	}
	g.journal.Log(journal.Event{
		Time: now, Kind: journal.KindSnapshot, Level: st.Level,
		Load1: st.Load1, Load5: st.Load5, Load15: st.Load15,
		Top: top, TopCPU: g.topCPU(procs, now), Held: g.heldStates(procs, now),
		SwapDelta: swapDelta, Msg: "swap=" + gib(st.SwapUsed),
	})
}

// heldStates reports each victim's tree as observed, so a process that keeps
// running after SIGSTOP shows up in the journal.
func (g *Guard) heldStates(procs []proc.Proc, now time.Time) []journal.Candidate {
	byPID := make(map[int32]proc.Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	out := make([]journal.Candidate, 0, len(g.held))
	for pid, h := range g.held {
		c := journal.Candidate{PID: pid, Name: h.name}
		state, alive, running := "gone", 0, 0
		for _, tpid := range h.tree {
			p, ok := byPID[tpid]
			if !ok {
				continue
			}
			alive++
			if !p.Stopped {
				running++
			}
			if tpid == pid {
				state = "running"
				if p.Stopped {
					state = "stopped"
				}
			}
			c.Footprint += p.Footprint
			cpu, _ := g.scorer.RecentCPU(p, now)
			c.CPU += cpu
		}
		c.Reason = fmt.Sprintf("state=%s running=%d/%d", state, running, alive)
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b journal.Candidate) int {
		return cmp.Compare(a.PID, b.PID)
	})

	return out
}

// topCPU ranks processes by CPU burn since the previous snapshot; the first
// tick after start has no previous sample, so the list can be empty.
func (g *Guard) topCPU(procs []proc.Proc, now time.Time) []journal.Candidate {
	cpus := make([]journal.Candidate, 0, len(procs))
	for _, p := range procs {
		cpu, ok := g.scorer.RecentCPU(p, now)
		if !ok {
			continue
		}
		cpus = append(cpus, journal.Candidate{PID: p.PID, Name: p.Name, Footprint: p.Footprint, CPU: cpu})
	}
	slices.SortFunc(cpus, func(a, b journal.Candidate) int {
		return cmp.Compare(b.CPU, a.CPU)
	})
	if len(cpus) > topN {
		cpus = cpus[:topN]
	}

	return cpus
}

// savePaused persists the held set so a restart can re-adopt it.
func (g *Guard) savePaused() {
	if g.cfg.PausedFile == "" || g.cfg.Mode != config.ModeProtect {
		return
	}
	recs := make([]pausedRecord, 0, len(g.held))
	for pid, h := range g.held {
		recs = append(recs, pausedRecord{
			PID: pid, Name: h.name, Footprint: h.footprint,
			Parent: h.parent, Cmdline: h.cmdline,
			Created: h.created, StoppedAt: h.stoppedAt, Hog: h.hog,
		})
	}
	raw, err := json.Marshal(recs)
	if err != nil {
		slog.Warn("paused state marshal failed", "err", err)
		return
	}
	if err := os.MkdirAll(filepath.Dir(g.cfg.PausedFile), dirPerm); err != nil {
		slog.Warn("paused state dir failed", "err", err)
		return
	}
	if err := os.WriteFile(g.cfg.PausedFile, raw, filePerm); err != nil {
		slog.Warn("paused state write failed", "err", err)
	}
}

// adopt re-tracks victims from a previous run whose PID and start time still
// match. A mismatched PID belongs to a new process and is left alone.
func (g *Guard) adopt() {
	if g.cfg.PausedFile == "" || g.cfg.Mode != config.ModeProtect {
		return
	}
	raw, err := os.ReadFile(g.cfg.PausedFile)
	if err != nil {
		return
	}
	var recs []pausedRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		return
	}
	procs, err := g.sys.Processes()
	if err != nil {
		return
	}
	byPID := make(map[int32]proc.Proc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	for _, r := range recs {
		p, ok := byPID[r.PID]
		if !ok || !p.Created.Equal(r.Created) {
			continue
		}
		g.held[r.PID] = &held{
			name: r.Name, footprint: r.Footprint, created: r.Created,
			parent: r.Parent, cmdline: r.Cmdline,
			stoppedAt: r.StoppedAt, tree: treeOf(r.PID, procs), hog: r.Hog,
		}
	}
}

// treeOf returns root plus all descendants, breadth-first (parent first).
func treeOf(root int32, procs []proc.Proc) []int32 {
	kids := make(map[int32][]int32)
	for _, p := range procs {
		kids[p.PPID] = append(kids[p.PPID], p.PID)
	}
	tree := []int32{root}
	for i := 0; i < len(tree); i++ {
		tree = append(tree, kids[tree[i]]...)
	}

	return tree
}

func gib(b uint64) string {
	return fmt.Sprintf("%.1f GB", float64(b)/float64(uint64(1)<<gibShift))
}
