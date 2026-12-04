//! Finds the best victim in `/proc` and terminates it through a pidfd, repeating until the
//! requested amount of memory is expected to be free.

use crate::config::{KillStrategy, RuntimeContext};
use crate::events::{Event, KillOutcome, LogLevel, SequenceOutcome, SkipReason};
use crate::logging;
use crate::policy::Breach;
use crate::procfs::{self, ProcReader};
use crate::targeting::{self, Eligibility, ProcessView};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

/// Skips (failed signals, reused PIDs) tolerated in one sequence before giving up.
const MAX_SKIPS: usize = 64;
/// How long to wait for a SIGKILLed process to finish exiting before moving on.
const SIGKILL_WAIT_MS: u64 = 2000;

#[derive(Debug, Clone, Copy)]
struct Champion {
    pid: u32,
    start_time: u64,
    match_index: Option<usize>,
    score: u64,
    rss_bytes: u64,
    /// Resident memory not shared with others: what killing this process alone releases.
    expected_free: u64,
}

pub struct Killer {
    /// Small /proc files: stat, statm, oom_score, comm, cgroup.
    reader: ProcReader,
    cmdline: ProcReader,
    name: String,
    cgroup: String,
    champion_name: String,
    error_text: String,
    skipped: Vec<u32>,
    page_size: u64,
    uid: u32,
    seq: u64,
}

impl Killer {
    pub fn new() -> Self {
        // SAFETY: plain libc queries without memory arguments.
        let (page_size, uid) = unsafe { (libc::sysconf(libc::_SC_PAGESIZE), libc::geteuid()) };
        Self {
            reader: ProcReader::new(16 * 1024),
            cmdline: ProcReader::new(128 * 1024),
            name: String::with_capacity(64),
            cgroup: String::with_capacity(4096),
            champion_name: String::with_capacity(64),
            error_text: String::with_capacity(256),
            skipped: Vec::with_capacity(MAX_SKIPS),
            page_size: if page_size > 0 {
                page_size as u64
            } else {
                4096
            },
            uid,
            seq: 0,
        }
    }

    /// `--no-kill`: report what would have started.
    pub fn dry_run(&mut self, breach: &Breach, target_free_bytes: u64) {
        self.seq += 1;
        emit_triggered(self.seq, breach, target_free_bytes);
        logging::log(LogLevel::Info, "--no-kill active: skipping kill sequence.");
    }

    pub fn run(&mut self, ctx: &RuntimeContext, breach: &Breach, target_free_bytes: u64) {
        self.seq += 1;
        let seq = self.seq;
        let started = Instant::now();
        emit_triggered(seq, breach, target_free_bytes);

        self.skipped.clear();
        let mut freed = 0u64;
        let mut killed_count = 0u32;

        let outcome = loop {
            let Some(victim) = self.find_champion(ctx) else {
                break SequenceOutcome::NoCandidates;
            };
            logging::emit(&Event::KillCandidate {
                seq,
                pid: victim.pid,
                name: &self.champion_name,
                match_index: victim.match_index,
                score: victim.score,
                rss_bytes: victim.rss_bytes,
                expected_free_bytes: victim.expected_free,
            });

            let attempt_started = Instant::now();
            match self.terminate(ctx, seq, &victim) {
                Ok(outcome) => {
                    logging::emit(&Event::KillResult {
                        seq,
                        pid: victim.pid,
                        name: &self.champion_name,
                        outcome,
                        elapsed_ms: attempt_started.elapsed().as_millis() as u64,
                    });
                    killed_count += 1;
                    freed += victim.expected_free;
                    if freed >= target_free_bytes {
                        break SequenceOutcome::TargetReached;
                    }
                }
                Err(reason) => {
                    logging::emit(&Event::KillCandidateSkipped {
                        seq,
                        pid: victim.pid,
                        reason,
                        error: (!self.error_text.is_empty()).then_some(self.error_text.as_str()),
                    });
                    // A reused PID is a new process that may deserve its own evaluation;
                    // anything else is excluded for the rest of this sequence.
                    if reason != SkipReason::PidReused {
                        self.skipped.push(victim.pid);
                    }
                    if self.skipped.len() >= MAX_SKIPS {
                        break SequenceOutcome::TooManyFailures;
                    }
                }
            }
        };

        logging::emit(&Event::KillSequenceEnd {
            seq,
            outcome,
            killed_count,
            expected_freed_bytes: freed,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }

    /// Scans `/proc` for the highest-priority eligible process. Processes whose cmdline,
    /// name or (when needed) cgroup can't be read are skipped: they can't be matched against
    /// `ignore_targets`, so they can't be shown to be safe to kill.
    fn find_champion(&mut self, ctx: &RuntimeContext) -> Option<Champion> {
        let my_pid = std::process::id();
        let is_root = self.uid == 0;
        let needs_cgroup = ctx.targets.needs_cgroup();
        let mut champion: Option<Champion> = None;

        let entries = match fs::read_dir("/proc") {
            Ok(entries) => entries,
            Err(e) => {
                self.error_text.clear();
                let _ = write!(self.error_text, "Cannot read /proc: {e}");
                logging::log(LogLevel::Error, &self.error_text);
                return None;
            }
        };

        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == my_pid || self.skipped.contains(&pid) {
                continue;
            }
            if !is_root {
                match entry.metadata() {
                    Ok(meta) if meta.uid() == self.uid => {}
                    _ => continue,
                }
            }

            // Identity: cmdline (empty for kernel threads and zombies), name, cgroup.
            let Ok(raw) = self.cmdline.read_pid_bytes(pid, "cmdline") else {
                continue;
            };
            let len = procfs::normalize_cmdline(raw);
            if len == 0 {
                continue;
            }
            let cmdline = procfs::utf8_prefix(&raw[..len]);

            self.name.clear();
            match self.reader.read_pid(pid, "comm") {
                Ok(comm) if !comm.trim().is_empty() => self.name.push_str(comm.trim()),
                _ => continue,
            }

            self.cgroup.clear();
            if needs_cgroup {
                match self
                    .reader
                    .read_pid(pid, "cgroup")
                    .ok()
                    .and_then(procfs::parse_cgroup_v2_path)
                {
                    Some(path) => self.cgroup.push_str(path),
                    None => continue,
                }
            }

            let view = ProcessView {
                name: &self.name,
                cmdline,
                cgroup: needs_cgroup.then_some(self.cgroup.as_str()),
            };
            let Eligibility::Candidate { match_index } = ctx.targets.classify(&view) else {
                continue;
            };
            if let Some(c) = &champion
                && targeting::compare_tier(match_index, c.match_index).is_gt()
            {
                continue;
            }

            // Resources and score.
            let Some(statm) = self
                .reader
                .read_pid(pid, "statm")
                .ok()
                .and_then(procfs::parse_statm)
            else {
                continue;
            };
            let rss_bytes = statm.resident * self.page_size;
            let expected_free = statm.resident.saturating_sub(statm.shared) * self.page_size;
            let score = match ctx.kill_strategy {
                KillStrategy::LargestRss => rss_bytes,
                KillStrategy::HighestOomScore => {
                    match self
                        .reader
                        .read_pid(pid, "oom_score")
                        .ok()
                        .and_then(procfs::parse_oom_score)
                    {
                        Some(s) => s,
                        None => continue,
                    }
                }
            };
            if let Some(c) = &champion
                && !targeting::beats((match_index, score), (c.match_index, c.score))
            {
                continue;
            }

            let Some(start_time) = self
                .reader
                .read_pid(pid, "stat")
                .ok()
                .and_then(procfs::parse_stat_start_time)
            else {
                continue;
            };
            champion = Some(Champion {
                pid,
                start_time,
                match_index,
                score,
                rss_bytes,
                expected_free,
            });
            self.champion_name.clear();
            self.champion_name.push_str(&self.name);
        }
        champion
    }

    /// SIGTERM, wait for exit up to `sigterm_wait_ms`, then SIGKILL. The pidfd pins the exact
    /// process once its start time is confirmed, so the PID can't be reused under us.
    fn terminate(
        &mut self,
        ctx: &RuntimeContext,
        seq: u64,
        victim: &Champion,
    ) -> Result<KillOutcome, SkipReason> {
        self.error_text.clear();
        let pidfd = match pidfd_open(victim.pid) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(KillOutcome::AlreadyGone),
            Err(e) => return Err(self.fail(SkipReason::SignalFailed, &e)),
        };

        match self.reader.read_pid(victim.pid, "stat") {
            Ok(stat) => match procfs::parse_stat_start_time(stat) {
                Some(st) if st == victim.start_time => {}
                Some(_) => return Err(SkipReason::PidReused),
                None => return Err(SkipReason::IdentityUnverifiable),
            },
            Err(e) if is_gone(&e) => return Ok(KillOutcome::AlreadyGone),
            Err(e) => return Err(self.fail(SkipReason::IdentityUnverifiable, &e)),
        }

        match pidfd_send_signal(&pidfd, libc::SIGTERM) {
            Ok(()) => {}
            Err(e) if is_gone(&e) => return Ok(KillOutcome::AlreadyGone),
            Err(e) => return Err(self.fail(SkipReason::SignalFailed, &e)),
        }
        logging::emit(&Event::KillSignal {
            seq,
            pid: victim.pid,
            signal: "SIGTERM",
        });
        if wait_for_exit(&pidfd, ctx.sigterm_wait_ms) {
            return Ok(KillOutcome::ExitedAfterTerm);
        }

        match pidfd_send_signal(&pidfd, libc::SIGKILL) {
            Ok(()) => {}
            Err(e) if is_gone(&e) => return Ok(KillOutcome::ExitedAfterTerm),
            Err(e) => return Err(self.fail(SkipReason::SignalFailed, &e)),
        }
        logging::emit(&Event::KillSignal {
            seq,
            pid: victim.pid,
            signal: "SIGKILL",
        });
        if !wait_for_exit(&pidfd, SIGKILL_WAIT_MS) {
            self.error_text.clear();
            let _ = write!(
                self.error_text,
                "PID {} still exiting {SIGKILL_WAIT_MS}ms after SIGKILL (likely in uninterruptible I/O)",
                victim.pid
            );
            logging::log(LogLevel::Warn, &self.error_text);
        }
        Ok(KillOutcome::Killed)
    }

    fn fail(&mut self, reason: SkipReason, e: &io::Error) -> SkipReason {
        self.error_text.clear();
        let _ = write!(self.error_text, "{e}");
        reason
    }
}

fn emit_triggered(seq: u64, breach: &Breach, target_free_bytes: u64) {
    logging::emit(&Event::KillTriggered {
        seq,
        metric: breach.metric,
        observed: breach.observed,
        threshold: breach.threshold,
        unit: breach.unit,
        psi_signal: breach.signal,
        target_free_bytes,
    });
}

fn is_gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags; on success it returns a new fd we own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened descriptor not owned elsewhere.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn pidfd_send_signal(fd: &OwnedFd, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: valid pidfd, null siginfo (kernel fills in a default one), no flags.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Waits until the process exits (pidfd becomes readable) or the timeout passes.
fn wait_for_exit(fd: &OwnedFd, timeout_ms: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, remaining.min(i32::MAX as u128) as i32) };
        if rc > 0 {
            return true;
        }
        if rc == 0 {
            return false;
        }
        // EINTR (e.g. our own SIGTERM handler): retry with the remaining time.
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::policy::{Metric, Unit};
    use std::process::{Child, Command};

    fn ctx(marker: &str, sigterm_wait_ms: u64) -> RuntimeContext {
        let text = format!(
            "kill_targets = [\"{marker}\"]\nignore_targets = []\nsigterm_wait_ms = {sigterm_wait_ms}\nkill_strategy = \"largest_rss\"\n[ram]\nkill_min_free_percent = 1.0\n"
        );
        toml::from_str::<Config>(&text)
            .unwrap()
            .build(1 << 30, || Ok(()))
            .unwrap()
    }

    fn breach() -> Breach {
        Breach {
            metric: Metric::Ram,
            observed: 0.5,
            threshold: 1.0,
            unit: Unit::Percent,
            signal: None,
        }
    }

    /// `sh -c 'exec sleep <marker>'`, optionally ignoring SIGTERM (ignored dispositions
    /// survive exec). The marker makes the process unique to this test.
    fn spawn(marker: &str, ignore_term: bool) -> Child {
        let trap = if ignore_term { "trap '' TERM; " } else { "" };
        Command::new("sh")
            .arg("-c")
            .arg(format!("{trap}exec sleep {marker}"))
            .spawn()
            .unwrap()
    }

    fn wait_until_exec(child: &Child, marker: &str) {
        let path = format!("/proc/{}/cmdline", child.id());
        for _ in 0..200 {
            if fs::read(&path).is_ok_and(|c| String::from_utf8_lossy(&c).starts_with("sleep")) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("child for {marker} never exec'd sleep");
    }

    #[test]
    fn selects_marked_process_and_sigterm_suffices() {
        let marker = "31.4159261";
        let mut child = spawn(marker, false);
        wait_until_exec(&child, marker);

        let ctx = ctx(marker, 5000);
        let mut killer = Killer::new();
        let champ = killer
            .find_champion(&ctx)
            .expect("marked child is a candidate");
        assert_eq!(champ.pid, child.id());
        assert_eq!(champ.match_index, Some(0));

        let started = Instant::now();
        assert_eq!(
            killer.terminate(&ctx, 1, &champ),
            Ok(KillOutcome::ExitedAfterTerm)
        );
        // Polling the pidfd returns on exit instead of sleeping the full sigterm_wait_ms.
        assert!(started.elapsed() < Duration::from_millis(2000));
        assert!(child.wait().is_ok());
    }

    #[test]
    fn escalates_to_sigkill_when_sigterm_is_ignored() {
        let marker = "31.4159262";
        let mut child = spawn(marker, true);
        wait_until_exec(&child, marker);

        let ctx = ctx(marker, 200);
        let mut killer = Killer::new();
        let champ = killer.find_champion(&ctx).unwrap();
        assert_eq!(killer.terminate(&ctx, 1, &champ), Ok(KillOutcome::Killed));
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn stale_start_time_is_reported_as_pid_reuse() {
        let marker = "31.4159263";
        let mut child = spawn(marker, false);
        wait_until_exec(&child, marker);

        let ctx = ctx(marker, 200);
        let mut killer = Killer::new();
        let mut champ = killer.find_champion(&ctx).unwrap();
        champ.start_time += 1;
        assert_eq!(
            killer.terminate(&ctx, 1, &champ),
            Err(SkipReason::PidReused)
        );
        // Untouched: still running.
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn sequence_stops_when_no_candidates_remain() {
        let marker = "31.4159264";
        let mut child = spawn(marker, false);
        wait_until_exec(&child, marker);

        // Asks for far more than a sleep process holds: kills it, then runs out of candidates.
        let ctx = ctx(marker, 2000);
        let mut killer = Killer::new();
        killer.run(&ctx, &breach(), u64::MAX);
        assert!(child.wait().is_ok());
        assert!(killer.find_champion(&ctx).is_none());
    }
}
