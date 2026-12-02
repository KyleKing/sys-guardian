package guard

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kyleking/sys-guardian/internal/journal"
	"github.com/kyleking/sys-guardian/internal/proc"
	"github.com/kyleking/sys-guardian/internal/score"
)

type tree struct {
	reasons []string
	score   float64
	mem     uint64
	size    int
	whole   bool
}

// Rank orders memory victims, best first. A disposable or neutral process whose
// descendants are all eligible and of those tiers counts as one victim with the tree's summed score and footprint, so
// many small workers can cross floor together; otherwise it counts alone.
func Rank(sc *score.Scorer, procs []proc.Proc, eligible func(proc.Proc) bool,
	floor uint64, now time.Time,
) []journal.Candidate {
	trees := weighTrees(sc, procs, eligible, now)
	out := make([]journal.Candidate, 0, len(procs))
	for _, p := range procs {
		t, ok := trees[p.PID]
		if !ok || t.mem < floor {
			continue
		}
		reasons := t.reasons
		if t.size > 1 {
			reasons = append(slices.Clone(reasons), "tree="+strconv.Itoa(t.size))
		}
		out = append(out, journal.Candidate{
			PID: p.PID, Name: p.Name, Footprint: t.mem, Score: t.score,
			Reason: strings.Join(reasons, " "),
		})
	}
	slices.SortStableFunc(out, func(a, b journal.Candidate) int {
		return cmp.Compare(b.Score, a.Score)
	})

	return out
}

func weighTrees(sc *score.Scorer, procs []proc.Proc, eligible func(proc.Proc) bool,
	now time.Time,
) map[int32]tree {
	byPID := make(map[int32]proc.Proc, len(procs))
	kids := make(map[int32][]int32)
	for _, p := range procs {
		byPID[p.PID] = p
		if p.PPID != p.PID {
			kids[p.PPID] = append(kids[p.PPID], p.PID)
		}
	}
	done := make(map[int32]tree, len(procs))
	var weigh func(pid int32) tree
	weigh = func(pid int32) tree {
		if t, ok := done[pid]; ok {
			return t
		}
		p := byPID[pid]
		done[pid] = tree{}
		s, reasons := sc.Score(p, now)
		if s < 0 || !eligible(p) {
			return tree{}
		}
		// Summing last-resort trees would make a whole terminal one victim.
		own := tree{
			reasons: reasons, score: s, mem: p.Footprint, size: 1,
			whole: sc.TierOf(p) != score.TierLastResort,
		}
		below := make([]tree, 0, len(kids[pid]))
		for _, kid := range kids[pid] {
			below = append(below, weigh(kid))
		}
		done[pid] = join(own, below)

		return done[pid]
	}
	for _, p := range procs {
		weigh(p.PID)
	}
	for pid, t := range done {
		if t.size == 0 {
			delete(done, pid)
		}
	}

	return done
}

// join folds kids into own when every one of them can be summed.
func join(own tree, kids []tree) tree {
	if !own.whole {
		return own
	}
	sum := own
	for _, k := range kids {
		if !k.whole {
			own.whole = false
			return own
		}
		sum.score += k.score
		sum.mem += k.mem
		sum.size += k.size
	}

	return sum
}
