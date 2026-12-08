# RAM Sentinel 🛡️

**The Surgical Memory Guardian for Linux Desktops.**

Your Linux froze because **you opened too many tabs**?

RAM Sentinel prevents that by killing only the **offending processes** *(like Chrome renderer tabs)* before your system locks up.

> *Stop nuking my entire browser when I'm opening too many tabs!*

No more:
- losing your entire browser session
- 30-second freezes before OOM kicks in
- random process deaths you didn’t anticipate

[![Build Status](https://img.shields.io/github/actions/workflow/status/benedictjohannes/ram-sentinel/releases.yml)](https://github.com/benedictjohannes/ram-sentinel/actions)
[![Crates.io](https://img.shields.io/crates/v/ram-sentinel)](https://crates.io/crates/ram-sentinel)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)  

**ram-sentinel** runs as a normal user (no root required) and keeps you informed via desktop notifications.

Unlike tools like `earlyoom` or `nohang`, it doesn’t kill your biggest app.  
It uses **Surgical Process Targeting** to remove only low-value processes (like individual browser tabs).

So when memory runs low:
- You get a warning before things go bad
- The *right* processes get killed first
- Your main apps stay alive

<details>
<summary>And it's cheap to run, too.</summary>
2026-04-02T16:15:54+07:00 benedictbench01 systemd[7099]: ram-sentinel.service: Consumed 14.525s CPU time over 1d 17h 6min 5.199s wall clock time, 6.9M memory peak, 612K memory swap peak.
</details>

## 🚀 What happens under memory pressure?

Without RAM Sentinel:
- System starts stuttering
- Everything freeze for ~30 seconds
- The OOM killer nukes your entire browser
- You lose all tabs and unsaved work

With RAM Sentinel:
- You get an early warning
- Only the **expendables** (e.g. individual Chrome tabs) are removed
- Your browser stays alive
- Your system stays responsive

<details>
<summary>See how it handles a real memory crisis</summary>
When your system runs low on memory, `ram-sentinel` manages the crisis in tiers:

**Step 1: The Warning**

![Warnings fired](./assets/Screenshot_260324_002845.warning.png)

*You get an early warning that your system is under pressure, but still responsive.*

**Step 2: The Kill**

![Kill sequence started](./assets/Screenshot_260324_002849.killStart.png)

*It starts removing pressure: killing processes marked as expendable (like heavy tabs).*

**Step 3: Peace Restored**

![Memory Restored](./assets/Screenshot_260324_002853.killDone.png)

*Pressure relieved. Your system stays smooth: no freeze, no mass process death, no surprises.*

> 👉 This is the difference between: reacting **after** your system is already unresponsive vs acting **before** things go bad.

</details>

| Feature         | Standard OOM Killer                                          | RAM Sentinel                                                                                                    |
| :-------------- | :----------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------- |
| **Targeting**   | Kills the parent process (Largest RSS). **Bye bye Browser.** | Targeted snipe. Kills `type=renderer` tabs first, or targets by **Cgroup v2** path. **Keeps Browser alive.**    |
| **Trigger**     | RAM Full (Too late) or blunt heuristic.                      | **PSI (Pressure)**: Detect when system *start stuttering*, before it freeze. Also monitors RAM/swap/zram usage. |
| **Safety**      | Can kill PID that was just reused (Race condition).          | **PID Identity Check**: Verifies process start time before killing.                                             |
| **UX**          | Silent death.                                                | **Notifications**: Warns you *before* killing. Tells you *what* it killed.                                      |
| **Permissions** | Root required.                                               | **Userspace**: Runs as YOU.                                                                                     |

## ⚡ Quick Start

You don't have to configure anything to get started. `ram-sentinel` ships with **[Sane Defaults](#sane-defaults-🛡️)** that work for most desktop users.

### Installation

#### Using Cargo

```bash
cargo install ram-sentinel
```

#### Binary download

```bash
curl -L https://github.com/benedictjohannes/ram-sentinel/releases/latest/download/ram-sentinel-linux-amd64 -o ram-sentinel && \
chmod +x ram-sentinel && \
sudo mv ram-sentinel /usr/local/bin/
```


### Run immediately

```bash
ram-sentinel
```

### Enable as a Service (Recommended)

Generate a systemd unit and enable it:

```bash
# Preview the unit file 
ram-sentinel --print-systemd-user-unit

# Install and Enable
mkdir -p ~/.config/systemd/user/
ram-sentinel --print-systemd-user-unit ~/.config/systemd/user/ram-sentinel.service
# edit if necessary
systemctl --user daemon-reload
systemctl --user enable --now ram-sentinel
```

> The unit's `ExecStart` points at the binary you ran. Run it from a stable location (`~/.cargo/bin`, `/usr/local/bin`), not a cargo `target/` directory: `cargo clean` would delete it and silently stop the service.

## ⚙️ Configuration

`ram-sentinel` looks for a config file in `$XDG_CONFIG_HOME/ram-sentinel.toml` (usually `~/.config/ram-sentinel.toml`).

### 🌟 Recommended Configuration

For the best "Anti-Freeze" experience, start with the provided [config.example.toml](config.example.toml). It includes pre-tuned settings for:
- **Surgical Targeting**: Kills browser renderers and dev tools before touching your IDE.
- **PSI (Pressure Stall Information)**: Acts when the system starts stuttering, preventing hard lockups.
- **Ignore List**: Protects your desktop environment and essential background services.

To use it:
```bash
curl -L https://raw.githubusercontent.com/benedictjohannes/ram-sentinel/master/config.example.toml -o ~/.config/ram-sentinel.toml
# edit to your liking
```

### Sane Defaults 🛡️

If no config file is found, `ram-sentinel` loads this configuration automatically.

<details>
<summary><b>View Sane Defaults: Conservative and prevents hard lockups.</b></summary>

```toml
check_interval_ms = 1000
warn_reset_ms = 30000
sigterm_wait_ms = 5000
kill_targets = [
  "type=renderer",
  "-contentproc"
]
allow_kill_outside_targets = false
ignore_targets = ["ram-sentinel"]
kill_strategy = "highest_oom_score"
kill_until = "kill_threshold"

[ram]
warn_min_free_percent = 15.0
kill_min_free_percent = 10.0
percent_base = "user_mem"
reclaimable_as_free_ratio = 0.25

# PSI, swap and zram monitoring are disabled by default to be safe
```
</details>

### 🔍 Validating your Configuration

You can verify your configuration file using the `--check-config` flag. This will load the config, validate all values and regex patterns, and print the effective configuration that `ram-sentinel` will use, what each RAM level is in bytes on this machine right now, and whether `earlyoom` or `systemd-oomd` is running alongside.

```bash
# Check your default config
ram-sentinel --check-config

# Check a specific config file
ram-sentinel --config my-test-config.toml --check-config
```

### 📜 Structured Logs

`--log-format json` prints one JSON object per line (`ts`, `mono_ms`, `level`, `event`, plus event fields), e.g. `warn`, `kill_triggered`, `kill_candidate`, `kill_result`, `kill_sequence_end`. Events of one kill sequence share a `seq` number. `--log-level debug` adds a `sample` line per check with every metric, including the RAM percent base (`ram_total_bytes`, `ram_percent_base`). The full event list is in [ARCHITECTURE.md](ARCHITECTURE.md).

## 🧠 Design Philosophy

`ram-sentinel` is built on the **Safety First** doctrine.

1.  **Priority Queues:** We define a priority system for processes. `kill_targets` are "Second Class Citizens" that gets sacrificed first. Processes in `ignore_targets` would never be targetted. Other apps are only touched if shedding the expendables didn't solve the memory crisis.
2.  **Identity Verification:** The sentinel opens a `pidfd` for the victim and confirms its start time matches the process it selected before signalling. From then on, signals go through the pidfd, which always refers to that exact process. A brand new process that grabbed a dead victim's PID can never be hit.
3.  **Strict Override:** Configuration follows a "Manual Override" logic. If you set a specific Byte limit (`500MB`), the vague Percentage limit (`5%`) is ignored. You get exactly what you ask for.
4.  **Fail Closed:** A process whose command line, name, or (when a rule needs it) cgroup can't be read is never killed, because it can't be checked against `ignore_targets`.
5.  **Stay Resident:** The sentinel locks its own memory (`mlockall`), so it isn't swapped out exactly when it has to act. Desktop notifications are sent from a separate thread, so a starved notification daemon can't delay a kill.
6.  **Kill Until:** By default a RAM kill frees just enough to climb back above the kill threshold. Set `kill_until = "warn_threshold"` to free enough to clear the warning too.
7.  **PSI Hysteresis:** After a PSI warning or kill, the next one waits until pressure has recovered (`warn_reset_percent`, `kill_reset_percent`), so recovery pressure after a kill does not cause a kill spiral or a stream of repeat warnings. A PSI kill re-arms after `kill_cooldown_ms` regardless, and RAM kills are never held back by it.
8.  **Full Swap Is Not an Emergency:** Only RAM (and PSI) kill. A swap or zram kill level makes RAM kills wait until that pool is exhausted too (RAM *and* swap, as in earlyoom), so a full swap with RAM to spare never kills anything. Swap and zram warnings likewise only fire while RAM is low, unless `warn_independently = true`. While RAM is low, the warning you get is the RAM one, with any full swap/zram noted alongside.
9.  **earlyoom-compatible percentages:** RAM percentages are taken of `MemAvailable + AnonPages` (`percent_base = "user_mem"`, the default), as earlyoom does, so kernel memory such as a full zram pool doesn't count as memory your apps could have. The default kill level, 10%, is where earlyoom sends SIGTERM. `percent_base = "mem_total"` uses a fixed `MemTotal` instead. Byte limits are unaffected.
10. **Don't Trust Every "Available" Byte:** `MemAvailable` counts kernel caches (mostly slab, `KReclaimable`) as free, but when RAM runs out fast with swap full the kernel often can't shrink them in time, and its own OOM killer fires first. By default only a quarter of them count as free (`reclaimable_as_free_ratio = 0.25`); 1.0 restores plain `MemAvailable`.

> `ram-sentinel` is heavily inspired by the excellent [`earlyoom`](https://github.com/rfjakob/earlyoom) and the modern [`systemd-oomd`](https://www.freedesktop.org/software/systemd/man/systemd-oomd.service.html), implementing many features I wished they had (like surgical dual-layer targeting and fine grained userspace notification). For a deeper dive into the architectural decisions, see [ARCHITECTURE.md](ARCHITECTURE.md).

### 🚧 Roadmap

The project is in an exciting early stage. I've used ram-sentinel on my CachyOS KDE desktop myself and it's been solid. But expect refinements and breaking (configuration) changes before 1.0. 

> Feedback, issues, and PRs are **very** welcome! Contributors wanted. 👋

#### 1. Comprehensive Integration Testing Framework

Unit tests cover what can be tested honestly: parsing real kernel text from `/proc`, the warn/kill decisions, target matching and configuration validation, plus real-process tests that spawn and terminate `sleep` children. What they can't prove is behavior under real memory pressure.

For that, the project aims to build a full end-to-end behavioral testing suite:
- Runs the **exact release binaries** in a clean, reproducible environment (e.g., a minimal Ubuntu VM via virsh with 2 CPUs / 4GB RAM—the perfect choke point).
- Includes a **coordinator** to orchestrate scenarios and a **troublemaker** to simulate realistic culprits (sleeping renderer tabs, RAM-hungry spikes, mixed workloads).
- Parses structured logs, monitors live PSI/meminfo, and asserts **surgical precision**: "Did it snipe only the lazy tabs without touching the IDE?"

This gives us rock-solid, real-world proof that ram-sentinel delivers on its promises—no hype, just results. Conceptual details in [TestingFramework.md](TestingFramework.md).

#### 2. Full System-Level Daemon Mode

Once the testing framework is battle-hardened, we'll expand beyond userspace:

- **Root Mode**: Optional system service for managing all system processes.
- **Notification Proxy**: Helper functionality to push notifications from the root daemon to user sessions.

The goal? Make ram-sentinel the go-to guardian for all things Linux: desktops, workstations, and servers. Okay, well, maybe not Android 😖
