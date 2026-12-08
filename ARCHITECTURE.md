# RAM Sentinel - Architecture & Design Specification

`ram-sentinel` is a robust userspace memory guardian for Linux.

## 🎯 Project Goals

1.  **Userspace First:** Run as a standard user (no root required) to manage user-owned processes.
2.  **Safety & Stability:** Never signal the wrong process (pidfd + start-time identity check). Never kill a process that can't be checked against `ignore_targets`.
3.  **Intelligent Shedding:** Identify and kill "low-value" targets (e.g., specific browser tabs) before killing main applications.
4.  **Universal Metrics:** Monitor RAM, Swap, ZRAM, and Kernel PSI (Pressure Stall Information).
5.  **Feedback:** Notify the user via desktop notifications (D-Bus) before and after actions.

## 🛠️ Technical Specification

**Language:** Rust (2024 Edition). Linux ≥ 5.3 (pidfd). PSI (4.20+) exposes both the `some` and `full` memory lines, so 5.3 is the only floor; a kernel without PSI is rejected at startup (exit 8) when `[psi]` is configured.

**Key Crates:**
- `libc`: `pidfd_open`, `pidfd_send_signal`, `poll`, `mlockall`.
- `nix`: Shutdown signal handlers.
- `serde`, `toml`: Strict configuration parsing (`deny_unknown_fields`).
- `serde_json`: Structured logging.
- `regex`: Pattern matching.
- `byte-unit` (5.0+): Parsing "1GB", "500MB".
- `notify-rust`: Desktop notifications.
- `clap`: CLI argument parsing.

`/proc` is parsed by hand (`procfs.rs`); no `sysinfo`.

**Key files**
- `main.rs` - startup, CLI parsing, memory locking, the main loop (sample → evaluate → act).
- `config.rs` - TOML shape (`Config`) and its validation into `RuntimeContext`.
- `config_error.rs` - configuration error types and exit codes.
- `procfs.rs` - pure parsers for `/proc` text, plus `ProcReader` (fixed buffer, allocated once).
- `monitor.rs` - reads a `Snapshot` per tick; owns the PSI baseline and warning debounce.
- `policy.rs` - pure decision logic: `evaluate(ctx, snapshot) -> Verdict`, PSI pressure math.
- `targeting.rs` - pure pattern compilation, matching, and candidate ranking.
- `killer.rs` - scans `/proc` for the best victim and terminates it through a pidfd.
- `events.rs` - `Event`, the structured log contract; also compact text and notification text.
- `logging.rs` - emits events to stdout and queues notifications to a worker thread.
- `system.rs` - writes a systemd user unit for `ram-sentinel`.

Reading and deciding are kept apart: `procfs`/`monitor`/`killer` do I/O, `policy`/`targeting` decide. Decisions are unit-tested with real kernel text; the killer is tested against real child processes.

### 1. Configuration Architecture

The system uses a **Strict Priority** model for configuration.

* **Logic:** Explicit byte limits (e.g., `kill_min_free_bytes`) always **override** percentage-based limits, resolved once at load into a single `Threshold` per level.
* **RAM percent base:** `[ram] percent_base` sets what RAM percentages are taken of, re-read every tick. `user_mem` (default) is `MemAvailable + AnonPages`, earlyoom's `UserMemTotal`: kernel memory (the zram pool, slab, GPU buffers, page tables) doesn't count, so the base shrinks as it grows and the same percentage means fewer bytes on a loaded machine. `mem_total` is `MemTotal`, a fixed base. Byte limits ignore it. Defaults are warn 15% / kill 10%: earlyoom sends SIGTERM at 10% of the same base, and our kill level is where the sequence starts with SIGTERM. `--check-config` prints the base, what counts as free, and each RAM level in bytes right now, and notes a running earlyoom/systemd-oomd (also logged at startup).
* **Reclaimable discount:** RAM "free" is `MemAvailable − (1 − reclaimable_as_free_ratio) × KReclaimable`, floored at 0; the ratio is 0.0-1.0, default 0.25. The kernel adds `KReclaimable` (slab plus misc reclaimable) into `MemAvailable` almost whole (`si_mem_available` keeps all but `min(half, wmark_low)`), but under a fast ramp with swap full it can't shrink it in time. In the 2026-12-09 drill the OOM killer fired with `MemAvailable` ≈ 1.03 GB, ≈ 0.93 GB of it reclaimable slab, so a 1000MB kill level never triggered. The discount is unconditional rather than tied to swap exhaustion: in gated configs RAM kills already wait for swap, so the result is the same without a step in the observed value. The cost is false positives right after a file walk, when slab is large and genuinely cheap to drop; 1.0 restores plain `MemAvailable`. The percent base uses undiscounted values. Kernels before 4.20 have no `KReclaimable`; it reads as 0 there.
* **Kill amount:** `kill_until = "kill_threshold"` (default) frees back to the RAM kill level; `"warn_threshold"` frees back to the RAM warn level (falling back to the kill level when no warn is set). PSI kills free `amount_to_free`.
* **Validation:** Fail fast on invalid configs, with exit codes:
    * 2 file unreadable / not found, 3 TOML syntax, unknown key, wrong type or bad size, 4 no metric enabled,
      5 value out of range, 6 `/proc/meminfo` unreadable, 7 PSI section invalid, 8 PSI unavailable,
      9 invalid pattern, 11 percent outside 0-100 or ratio outside 0-1, 12 swap/zram level without the RAM level it gates (or `warn_independently` in `[ram]`, or `percent_base`/`reclaimable_as_free_ratio` in `[swap]`/`[zram]`).
    * Ranges: `check_interval_ms` and `psi.check_interval_ms` 100ms-300s, `warn_reset_ms` 1s-24h, `sigterm_wait_ms` 0-60s, `psi.kill_cooldown_ms` 0-1h.
    * PSI hysteresis: `warn_reset_percent` < `warn_max_percent`, and `kill_reset_percent` < `kill_max_percent`; the defaults are half of warn, and the midpoint of warn and kill. `kill_reset_percent` must also be above `warn_max_percent` when `warn_signal` equals `kill_signal`. With different signals the levels aren't comparable (`full` ≤ `some`), so that check is dropped and the default is half of kill.
    * All patterns are compiled at startup.

### 2. Targeting Logic (`kill_targets` & `ignore_targets`)

The system identifies processes using a "Hit List" strategy.

**Matching Rules:**
1.  **Regex:** If string is enclosed in `/.../` (e.g., `/firefox-bin/`), treat as Regex. Check against Name (`comm`) and Command Line.
2.  **Prefix:** If string starts with `^` (e.g., `^/usr/lib/electron`), matches ONLY the start of the command line.
3.  **Substring:** Otherwise, simple substring match against Name or Command Line.
4.  **Scoped (Dual-Layer):** `@[CGROUP_PATTERN]@ PROCESS_PATTERN` matches the cgroup v2 path FIRST, then the process pattern.

**Fail closed:** processes with an empty/unreadable command line (kernel threads, zombies), unreadable name, or unreadable cgroup (when any pattern is scoped) are never candidates.

**Priority Queue:**
* `kill_targets` is an ordered list. Index 0 has the **highest kill priority**.
* Candidates matching early entries are selected before those matching later entries.
* Processes matching no kill target are candidates only when `allow_kill_outside_targets = true` (or `kill_targets` is empty), and rank after all matches.

### 3. Monitoring State Machine (`monitor.rs` + `policy.rs`)

Each tick reads a snapshot, then evaluates in strict order of urgency:

1.  **Kill Triggers** (first match wins):
    * **RAM:** free (see the reclaimable discount) < limit, **and** free < limit for every configured swap/zram kill level (earlyoom's rule). Swap and zram never kill on their own: a full swap with RAM to spare is not an emergency, and a kill can't empty it (survivors' pages stay swapped out). A pool with no active device (`total == 0`) or unreadable `/proc/swaps` counts as exhausted, so it never holds RAM kills back; the monitor logs when a configured device disappears or returns. A swap/zram kill level requires a RAM kill level.
    * **PSI:** stall % of `kill_signal` over the PSI window > `kill_max_percent`. Not gated: it is the backstop for RAM running out before swap fills (badly compressible zram, large disk swap). Startup logs a note when swap/zram gates RAM kills but PSI has no kill level.
2.  **Warning Triggers**, sent at most once per `warn_reset_ms`, in this order:
    * A RAM kill held back by the swap/zram gate, reported as a RAM `warn` at the kill threshold.
    * RAM.
    * Swap, then zram, with `warn_independently = true`, while RAM is above its warn level.
    * PSI.

    Swap and zram never warn on their own otherwise: a non-independent warn level requires a RAM warn level, and its breach is attached to the RAM warning as `context` (swap, then zram; independent pools too while RAM is low). The RAM breach leads because it's what the user can act on; a full swap alone says little, since survivors' pages stay swapped out after any pressure event.

**PSI signals:** `warn_signal` and `kill_signal` each pick `some` (default; at least one task stalled, early and sensitive) or `full` (all non-idle tasks stalled, a real freeze). Both counters are read from the same window; each level, and each hysteresis latch, uses its own signal.

**PSI:** pressure = growth of the signal's `total=` (µs) / wall time (µs), timestamped right after the read. Only a freshly closed window is evaluated. Readings up to 110% are clamped to 100% (timing jitter in a full stall); above that the sample is discarded (`psi_sample_rejected`). The PSI window restarts after every kill sequence so pre-kill stalls can't trigger another one.

**PSI hysteresis:** a PSI warning latches PSI warnings until pressure falls below `warn_reset_percent`. A PSI kill latches PSI kills (and warnings) until pressure falls below `kill_reset_percent` **or** `kill_cooldown_ms` has passed, so sustained pressure that a kill didn't relieve is acted on again instead of ignored. The latches only cover PSI; RAM kills are never held back by them. Each release logs `psi_rearmed`.

**After a kill:** wait at least 1s before the next check: `MemAvailable` lags process exit because per-CPU memory counters are folded about once a second.

`--no-kill` reports kill triggers but debounces them like warnings.

### 4. The Kill Sequence (`killer.rs`)

**Strategy:** "Safety First, Double Tap"
1.  **Discovery:** Scan `/proc`. Skip self, other users' processes (unless root), fail-closed processes, `ignore_targets`, and processes already skipped in this sequence.
2.  **Sorting:** Primary: `kill_targets` match index (ascending). Secondary: `kill_strategy` score (RSS or OOM score); ties keep the first found.
3.  **Execution:**
    * Open a pidfd, then **verify identity**: the start time in `/proc/<pid>/stat` must match the selected victim. The pidfd then refers to that exact process.
    * Send `SIGTERM` via the pidfd, and poll it for exit up to `sigterm_wait_ms` (returns as soon as it exits).
    * Still running: send `SIGKILL`, wait up to 2s for exit.
    * *Loop:* Continue until expected freed memory (resident minus shared pages, per victim) reaches the target. Give up after 64 skipped candidates.

### 5. Memory Residency

The crux: ram-sentinel must not need memory, or wait on memory, at the moment memory is scarcest.
* `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)` at startup keeps every touched page resident (no swap-in delay when it wakes up to act). Failure (memlock limit) is logged and reported as `locked_memory: false`.
* `/proc` buffers are allocated once; the steady state doesn't grow.
* Nothing in the monitor or kill path blocks on other processes: desktop notifications go through a bounded queue (dropped when full) to a worker thread, since D-Bus calls wait for the notification server.
* Small transient allocations (log lines, directory entries) are acceptable: the allocator reuses freed memory without faulting in new pages.

### 6. Structured Log Contract (`events.rs`)

`--log-format json` prints one object per line: `ts` (RFC 3339, ms), `mono_ms` (since start), `level`, `event`, plus fields. Freeze this before relying on it in external tooling.

| `event` | level | fields |
|---|---|---|
| `log` | any | `text` |
| `startup` | INFO | `version`, `pid`, `metrics_enabled[]`, `check_interval_ms`, `psi_interval_ms`, `locked_memory`, `rss_bytes` |
| `sample` | DEBUG | `ram_free_bytes/percent` (after the reclaimable discount), `ram_total_bytes` (the percent base's current size), `ram_percent_base` (`user_mem`\|`mem_total`), `ram_kreclaimable_bytes` (raw), `ram_reclaimable_as_free_ratio`, `swap_free_bytes/percent`, `zram_free_bytes/percent`, `psi_some_percent`, `psi_full_percent`, `psi_window_ms` |
| `psi_sample_rejected` | WARN | `computed_percent`, `window_ms`, `reason` |
| `warn` | WARN | `metric` (`ram`\|`swap`\|`zram`\|`psi`), `observed`, `threshold`, `unit` (`bytes`\|`percent`), `psi_signal` (`some`\|`full`, null for non-PSI), `context[]` (swap/zram breaches crossed with a RAM warning: `metric`, `observed`, `threshold`, `unit`; empty otherwise) |
| `warn_suppressed` | DEBUG | `metric`, `next_allowed_in_ms` |
| `psi_rearmed` | INFO | `latch` (`warn`\|`kill`), `reason` (`below_reset`\|`cooldown_elapsed`) |
| `kill_triggered` | ERROR | `seq`, `metric`, `observed`, `threshold`, `unit`, `psi_signal`, `target_free_bytes` |
| `kill_candidate` | INFO | `seq`, `pid`, `name`, `match_index` (null outside targets), `score`, `rss_bytes`, `expected_free_bytes` |
| `kill_signal` | DEBUG | `seq`, `pid`, `signal` |
| `kill_result` | INFO | `seq`, `pid`, `name`, `outcome` (`exited_after_term`\|`killed`\|`already_gone`), `elapsed_ms` |
| `kill_candidate_skipped` | INFO | `seq`, `pid`, `reason` (`pid_reused`\|`identity_unverifiable`\|`signal_failed`), `error` |
| `kill_sequence_end` | INFO / WARN | `seq`, `outcome` (`target_reached`\|`no_candidates`\|`too_many_failures`), `killed_count`, `expected_freed_bytes`, `duration_ms` |

For RAM/swap/zram, `observed` is what's free; for PSI it's the stall percentage. Notifications (independent of `--log-level`): `warn`, `kill_triggered`, `kill_result`, `kill_sequence_end` unless `target_reached`, and `log` at WARN/ERROR.
