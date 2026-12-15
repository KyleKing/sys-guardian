package score_test

import (
	"strings"
	"testing"
	"time"

	"github.com/kyleking/sys-guardian/internal/proc"
	"github.com/kyleking/sys-guardian/internal/score"
)

const gib = 1 << 30

func mkProc(pid int32, name, cmd string) proc.Proc {
	return proc.Proc{
		PID: pid, Name: name, Args: strings.Fields(cmd), Cmdline: cmd, Footprint: gib, Created: time.Now(),
	}
}

func TestTierOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		proc proc.Proc
		want score.Tier
	}{
		{
			name: "tsc watcher", proc: mkProc(1, "node", "node /x/typescript/bin/tsc --watch"),
			want: score.TierDisposable,
		},
		{
			proc: mkProc(2, "Google Chrome", "/x/Google Chrome.app/Contents/MacOS/Google Chrome"),
			want: score.TierLastResort, name: "chrome main",
		},
		{
			proc: mkProc(3, "Chrome Helper", "/x/Helpers/Google Chrome Helper --type=renderer"),
			want: score.TierDisposable, name: "chrome helper",
		},
		{name: "wezterm", proc: mkProc(4, "wezterm-gui", "wezterm-gui"), want: score.TierLastResort},
		{name: "launchd", proc: mkProc(5, "launchd", "/sbin/launchd"), want: score.TierNever},
		{name: "windowserver", proc: mkProc(6, "WindowServer", "/x/WindowServer -daemon"), want: score.TierNever},
		{name: "self", proc: mkProc(7, "sys-guardian", "sys-guardian daemon"), want: score.TierNever},
		{name: "arc inside search", proc: mkProc(15, "searched", "searched --index"), want: score.TierNeutral},
		{name: "tsc inside a word", proc: mkProc(16, "itsctl", "itsctl run"), want: score.TierNeutral},
		{name: "digit suffix", proc: mkProc(17, "iTerm2", "iTerm2"), want: score.TierLastResort},
		{name: "argument is not a program", proc: mkProc(18, "git", "git log -- src/code"), want: score.TierNeutral},
		{name: "inline shell code", proc: mkProc(19, "zsh", "zsh -c eslint"), want: score.TierNeutral},
		{
			proc: mkProc(20, "node", "node /x/node_modules/pyright/langserver.index.js --stdio"),
			want: score.TierDisposable, name: "npm package",
		},
		{
			proc: mkProc(21, "node", "node /x/node_modules/@anthropic-ai/claude-code/cli.js"),
			want: score.TierLastResort, name: "scoped npm package",
		},
		{name: "python module", proc: mkProc(22, "python3.13", "python3.13 -m aider"), want: score.TierLastResort},
		{name: "listed compound", proc: mkProc(23, "xcodebuild", "xcodebuild test"), want: score.TierLastResort},
		{name: "mystery", proc: mkProc(8, "mystery", "mystery --flag"), want: score.TierNeutral},
		{
			proc: mkProc(9, "mediaanalysisd", "/usr/libexec/mediaanalysisd"),
			want: score.TierLastResort, name: "platform daemon",
		},
		{
			proc: mkProc(10, "helpd", "/System/Library/x.framework/helpd"),
			want: score.TierLastResort, name: "system framework",
		},
		{
			proc: mkProc(11, "com.apple.Virtualization.VirtualMachine", "com.apple.Virtualization.VirtualMachine"),
			want: score.TierNever, name: "virtual machine",
		},
		{name: "homebrew sbin", proc: mkProc(12, "mtr", "/opt/homebrew/sbin/mtr"), want: score.TierNeutral},
		{
			proc: mkProc(13, "DaisyDisk", "/Applications/DaisyDisk.app/Contents/MacOS/DaisyDisk"),
			want: score.TierLastResort, name: "app gui",
		},
		{
			proc: mkProc(15, "Firefox GPU Helper", "/Applications/Firefox.app/Contents/MacOS/plugin-container gpu"),
			want: score.TierNever, name: "firefox gpu helper",
		},
		{
			proc: mkProc(16, "Chrome Helper", "/x/Chrome.app/Contents/MacOS/Chrome Helper --type=gpu"),
			want: score.TierNever, name: "chromium gpu process",
		},
		{
			proc: mkProc(14, "Acme Helper", "/x/Acme.app/Contents/MacOS/Acme Helper --type=renderer"),
			want: score.TierLastResort, name: "app helper",
		},
	}
	sc := score.New(nil, nil, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sc.TierOf(tt.proc); got != tt.want {
				t.Errorf("TierOf(%s) = %d, want %d", tt.proc.Name, got, tt.want)
			}
		})
	}
}

func TestTierOf_UserNeverOverridesDisposable(t *testing.T) {
	t.Parallel()
	sc := score.New(nil, nil, []string{"tsc"})
	p := mkProc(1, "node", "node tsc --watch")
	if got := sc.TierOf(p); got != score.TierNever {
		t.Errorf("TierOf = %d, want TierNever (user protect list wins)", got)
	}
}

func TestTierOf_StableAge(t *testing.T) {
	t.Parallel()
	sc := score.New(nil, nil, nil, score.WithStableAge(30*time.Minute))

	old := mkProc(1, "node", "node /x/typescript/bin/tsc --watch")
	old.Created = time.Now().Add(-time.Hour)
	if got := sc.TierOf(old); got != score.TierLastResort {
		t.Errorf("established tsc TierOf = %d, want TierLastResort", got)
	}

	young := mkProc(2, "node", "node /x/typescript/bin/tsc --watch")
	if got := sc.TierOf(young); got != score.TierDisposable {
		t.Errorf("fresh tsc TierOf = %d, want TierDisposable", got)
	}

	oldNever := mkProc(3, "launchd", "/sbin/launchd")
	oldNever.Created = time.Now().Add(-time.Hour)
	if got := sc.TierOf(oldNever); got != score.TierNever {
		t.Errorf("established launchd TierOf = %d, want TierNever", got)
	}
}

func TestScore(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tests := []struct {
		name  string
		procs []proc.Proc
		want  int32 // PID expected to score highest
	}{
		{
			"disposable beats larger neutral",
			[]proc.Proc{
				{PID: 1, Name: "node", Cmdline: "node tsc --watch", Footprint: 4 * gib, Created: now},
				{PID: 2, Name: "app", Cmdline: "app", Footprint: 5 * gib, Created: now},
			},
			1,
		},
		{
			"neutral beats larger last-resort",
			[]proc.Proc{
				{PID: 1, Name: "app", Cmdline: "app", Footprint: 3 * gib, Created: now},
				{PID: 2, Name: "wezterm-gui", Cmdline: "wezterm-gui", Footprint: 6 * gib, Created: now},
			},
			1,
		},
		{
			"never is negative",
			[]proc.Proc{
				{PID: 1, Name: "launchd", Cmdline: "/sbin/launchd", Footprint: 9 * gib, Created: now},
				{PID: 2, Name: "app", Cmdline: "app", Footprint: 1 * gib, Created: now},
			},
			2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sc := score.New(nil, nil, nil)
			var best int32
			bestScore := -1.0
			for _, p := range tt.procs {
				p.Args = strings.Fields(p.Cmdline)
				s, _ := sc.Score(p, now)
				if s > bestScore {
					bestScore, best = s, p.PID
				}
			}
			if best != tt.want {
				t.Errorf("best victim = pid %d, want %d", best, tt.want)
			}
		})
	}
}

func TestScore_GrowthAndCPURecorded(t *testing.T) {
	t.Parallel()
	sc := score.New(nil, nil, nil)
	t0 := time.Now()
	p := mkProc(7, "node", "node tsc --watch")
	p.Footprint, p.Created = 2*gib, t0
	sc.Observe([]proc.Proc{p}, t0)

	t1 := t0.Add(10 * time.Second)
	p.Footprint = 3 * gib // +1 GiB in 10s
	p.CPUTotal = 20       // 200% recent CPU
	sc.Observe([]proc.Proc{p}, t1)

	s, reasons := sc.Score(p, t1)
	joined := strings.Join(reasons, " ")
	if s <= float64(p.Footprint)/gib {
		t.Errorf("score %f should exceed bare footprint for a fast-growing disposable", s)
	}
	if want := "d_rss=1024MB"; !strings.Contains(joined, want) {
		t.Errorf("reasons %q missing %q", joined, want)
	}
}
