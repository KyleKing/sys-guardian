// Package proc enumerates running processes with memory and CPU counters.
package proc

import "time"

// Proc is a point-in-time snapshot of one process.
type Proc struct {
	Created time.Time
	Name    string
	Cmdline string
	Args    []string
	// Footprint counts compressed and swapped pages on darwin; elsewhere it is RSS.
	Footprint uint64
	CPUTotal  float64
	PID       int32
	PPID      int32
	Stopped   bool
}
