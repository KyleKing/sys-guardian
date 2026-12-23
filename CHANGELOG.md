## v1.7.0 (2026-12-23)

### Feat

- stop test Postgres servers left behind by an ended pytest run

## v1.6.1 (2026-12-15)

### Fix

- **guard**: resume held processes in batches once load calms
- **score**: never stop browser GPU helpers

## v1.6.0 (2026-12-10)

### Feat

- **guard**: tell a paused foreground program's pane how to bring it back

## v1.5.6 (2026-12-04)

### Fix

- **guard**: require sustained low memory before terminating held processes

## v1.5.5 (2026-12-02)

### Fix

- **report**: drop decisions with no victim from status
- **service**: wait for the old agent to exit before bootstrapping on reinstall
- **score**: match built-in tiers on program names instead of every argument

## v1.5.4 (2026-12-02)

### Fix

- **report**: show recent interventions in status instead of a screen of snapshots
- **score**: match tier patterns as whole words so arc no longer catches search
- **guard**: escalate on swap growth only inside a spike window, never from a load storm alone

## v1.5.3 (2026-12-02)

### Fix

- **service**: keep the executable symlink in the plist so upgrades do not orphan the agent
- **guard**: continue a stopped tree after SIGTERM so it can shut down gracefully
- **guard**: apply the memory floor to process trees so small worker pools are eligible
- **proc**: measure processes by physical footprint so compressed memory still counts

## v1.5.2 (2026-12-02)

### Fix

- **goreleaser**: clear only the quarantine attribute in the Homebrew cask

## v1.5.1 (2026-11-29)

### Fix

- use postflight_steps in the Homebrew cask

## v1.5.0 (2026-11-12)

### Feat

- roll oversized journal aside to events.jsonl.old on open

### Refactor

- extract internal/report and trim dead surface

## v1.4.0 (2026-11-12)

### Feat

- structure pause notifications as headline, evidence, outcome

### Fix

- cap storm holds and quiet repeat pause notifications
- drop tree phrasing from load notifications for single-process victims
- pause load storms at the spawner, not worker-by-worker

## v1.3.0 (2026-11-11)

### Feat

- **score**: protect established processes past stable_age

### Fix

- **score**: treat app-bundle processes as last-resort

## v1.2.0 (2026-11-11)

### Feat

- **score**: classify apple platform binaries as last-resort

### Fix

- **score**: never target virtualization vms
- **config**: retune defaults toward leniency
- **guard**: spare hogs and respawns until real pressure

## v1.1.0 (2026-11-11)

### Feat

- **guard**: pause top CPU consumers under sustained system load
- **journal**: record load averages and top CPU consumers in snapshots

### Fix

- **service**: run the agent as Interactive so launchd sheds it last
- **guard**: tick on startup instead of after the first poll interval

### Perf

- **proc**: enumerate via kern.proc.all plus one proc_pidinfo per process

## v1.0.1 (2026-11-10)

### Fix

- compile on non-darwin so CI and goreleaser pass

## v1.0.0 (2026-11-10)

### Feat

- rename ram-protector to sys-guardian
- hold victims through swap storms and pause sustained cpu burners

## v0.4.0 (2026-11-09)

### Feat

- alert on kill only, with parent, age, and cmdline diagnostics
- sticky alert dialogs for term/kill; tombstone killed pids

### Fix

- use display alert message parameter for sticky dialogs
- show hog ceiling in check output

## v0.3.0 (2026-11-08)

### Feat

- stop disposable hogs over an RSS ceiling even when healthy
- trigger on swap growth, not only memorystatus level

### Fix

- record victim name on signal events in the journal
- class interactive agent CLIs as last-resort victims

## v0.2.0 (2026-11-07)

### Feat

- add pause-first guard state machine and launchd agent
- add victim scoring, journal, and notifications
- add config, memory, and process sampling

## v0.1.0 (2026-11-07)

### Feat

- Initialize from my_go_template
