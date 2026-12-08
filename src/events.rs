//! Structured events: the JSON log contract, compact text, and notification text all come from here.

use crate::config::PercentBase;
use crate::policy::{Breach, Metric, PsiSignal, Unit};
use byte_unit::{Byte, UnitType};
use clap::ValueEnum;
use serde::{Serialize, Serializer};
use std::fmt;

#[derive(Debug, Copy, Clone, PartialEq, PartialOrd, Serialize, ValueEnum)]
#[repr(u8)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => LogLevel::Error,
            2 => LogLevel::Warn,
            4 => LogLevel::Debug,
            _ => LogLevel::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "ERROR",
            LogLevel::Warn => "WARN",
            LogLevel::Info => "INFO",
            LogLevel::Debug => "DEBUG",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, ValueEnum)]
#[repr(u8)]
pub enum LogMode {
    Compact = 0,
    Json = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KillOutcome {
    /// Exited within `sigterm_wait_ms` of SIGTERM.
    ExitedAfterTerm,
    /// Needed SIGKILL.
    Killed,
    /// Gone before we signalled it.
    AlreadyGone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PsiLatch {
    Warn,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RearmReason {
    BelowReset,
    CooldownElapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The PID now belongs to a different process than the one selected.
    PidReused,
    /// The process start time could not be read to confirm identity.
    IdentityUnverifiable,
    SignalFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SequenceOutcome {
    TargetReached,
    NoCandidates,
    TooManyFailures,
}

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event<'a> {
    Log {
        #[serde(skip)]
        level: LogLevel,
        text: &'a str,
    },
    Startup {
        version: &'a str,
        pid: u32,
        metrics_enabled: &'a [&'a str],
        check_interval_ms: u64,
        psi_interval_ms: Option<u64>,
        locked_memory: bool,
        rss_bytes: u64,
    },
    Sample {
        ram_free_bytes: Option<u64>,
        ram_free_percent: Option<f64>,
        /// What `ram_free_percent` is a percentage of, and its current size.
        ram_total_bytes: Option<u64>,
        ram_percent_base: Option<PercentBase>,
        /// Raw `KReclaimable`; `ram_free_bytes` counts this ratio of it.
        ram_kreclaimable_bytes: Option<u64>,
        ram_reclaimable_as_free_ratio: Option<f32>,
        swap_free_bytes: Option<u64>,
        swap_free_percent: Option<f64>,
        zram_free_bytes: Option<u64>,
        zram_free_percent: Option<f64>,
        psi_some_percent: Option<f64>,
        psi_full_percent: Option<f64>,
        psi_window_ms: Option<u64>,
    },
    PsiSampleRejected {
        computed_percent: f64,
        window_ms: u64,
        reason: &'a str,
    },
    Warn {
        metric: Metric,
        observed: f64,
        threshold: f64,
        unit: Unit,
        psi_signal: Option<PsiSignal>,
        /// Swap/zram warn levels crossed alongside a RAM warning.
        #[serde(serialize_with = "present_breaches")]
        context: &'a [Option<Breach>],
    },
    WarnSuppressed {
        metric: Metric,
        next_allowed_in_ms: u64,
    },
    PsiRearmed {
        latch: PsiLatch,
        reason: RearmReason,
    },
    KillTriggered {
        seq: u64,
        metric: Metric,
        observed: f64,
        threshold: f64,
        unit: Unit,
        psi_signal: Option<PsiSignal>,
        target_free_bytes: u64,
    },
    KillCandidate {
        seq: u64,
        pid: u32,
        name: &'a str,
        match_index: Option<usize>,
        score: u64,
        rss_bytes: u64,
        expected_free_bytes: u64,
    },
    KillSignal {
        seq: u64,
        pid: u32,
        signal: &'a str,
    },
    KillResult {
        seq: u64,
        pid: u32,
        name: &'a str,
        outcome: KillOutcome,
        elapsed_ms: u64,
    },
    KillCandidateSkipped {
        seq: u64,
        pid: u32,
        reason: SkipReason,
        error: Option<&'a str>,
    },
    KillSequenceEnd {
        seq: u64,
        outcome: SequenceOutcome,
        killed_count: u32,
        expected_freed_bytes: u64,
        duration_ms: u64,
    },
}

fn present_breaches<S: Serializer>(b: &&[Option<Breach>], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(b.iter().flatten())
}

impl Event<'_> {
    pub fn severity(&self) -> LogLevel {
        match self {
            Event::Log { level, .. } => *level,
            Event::Sample { .. } | Event::WarnSuppressed { .. } | Event::KillSignal { .. } => {
                LogLevel::Debug
            }
            Event::Startup { .. }
            | Event::PsiRearmed { .. }
            | Event::KillCandidate { .. }
            | Event::KillResult { .. }
            | Event::KillCandidateSkipped { .. } => LogLevel::Info,
            Event::KillSequenceEnd { outcome, .. } => match outcome {
                SequenceOutcome::TargetReached => LogLevel::Info,
                _ => LogLevel::Warn,
            },
            Event::Warn { .. } | Event::PsiSampleRejected { .. } => LogLevel::Warn,
            Event::KillTriggered { .. } => LogLevel::Error,
        }
    }

    /// Desktop notification (summary, icon) for events the user should see.
    pub fn notification(&self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            Event::Warn { metric, .. } => (
                match metric {
                    Metric::Ram => "Low Memory Warning",
                    Metric::Swap => "Low Swap Warning",
                    Metric::Zram => "Low ZRAM Warning",
                    Metric::Psi => "Memory Pressure Warning",
                },
                "dialog-warning",
            ),
            Event::KillTriggered { .. } => ("Kill Sequence Initiated", "process-stop"),
            Event::KillResult { .. } => ("System Load Shedding", "process-stop"),
            Event::KillSequenceEnd { outcome, .. }
                if *outcome != SequenceOutcome::TargetReached =>
            {
                ("Kill Sequence Aborted", "dialog-error")
            }
            Event::Log {
                level: LogLevel::Warn,
                ..
            } => ("RAM Sentinel Warning", "dialog-warning"),
            Event::Log {
                level: LogLevel::Error,
                ..
            } => ("RAM Sentinel Error", "dialog-error"),
            _ => return None,
        })
    }
}

pub struct Bytes(pub u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:.2}",
            Byte::from_u64(self.0).get_appropriate_unit(UnitType::Decimal)
        )
    }
}

struct Opt<T>(Option<T>);

impl<T: fmt::Display> fmt::Display for Opt<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(v) => v.fmt(f),
            None => f.write_str("N/A"),
        }
    }
}

struct Pct(f64);

impl fmt::Display for Pct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.2}%", self.0)
    }
}

fn metric_name(m: Metric) -> &'static str {
    match m {
        Metric::Ram => "RAM",
        Metric::Swap => "Swap",
        Metric::Zram => "ZRAM",
        Metric::Psi => "Memory pressure",
    }
}

/// `observed` vs `threshold` in their unit, with the comparison that actually triggered.
fn write_breach(
    f: &mut fmt::Formatter<'_>,
    metric: Metric,
    observed: f64,
    threshold: f64,
    unit: Unit,
    psi_signal: Option<PsiSignal>,
) -> fmt::Result {
    let name = metric_name(metric);
    match (metric, unit) {
        (Metric::Psi, _) => {
            let signal = match psi_signal {
                Some(PsiSignal::Full) => " (full)",
                _ => "",
            };
            write!(
                f,
                "{name}{signal} {} > limit {}",
                Pct(observed),
                Pct(threshold)
            )
        }
        (_, Unit::Bytes) => write!(
            f,
            "{name} free {} < limit {}",
            Bytes(observed as u64),
            Bytes(threshold as u64)
        ),
        (_, Unit::Percent) => {
            write!(
                f,
                "{name} free {} < limit {}",
                Pct(observed),
                Pct(threshold)
            )
        }
    }
}

impl fmt::Display for Event<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Log { text, .. } => f.write_str(text),
            Event::Startup {
                version,
                metrics_enabled,
                check_interval_ms,
                locked_memory,
                rss_bytes,
                ..
            } => write!(
                f,
                "ram-sentinel {version} started. Monitoring: {}. Interval: {check_interval_ms}ms. Memory locked: {locked_memory}. RSS: {}",
                metrics_enabled.join(", "),
                Bytes(*rss_bytes)
            ),
            Event::Sample {
                ram_free_bytes,
                swap_free_bytes,
                zram_free_bytes,
                psi_some_percent,
                psi_full_percent,
                ..
            } => write!(
                f,
                "RAM free: {}, Swap free: {}, ZRAM free: {}, PSI some/full: {}/{}",
                Opt(ram_free_bytes.map(Bytes)),
                Opt(swap_free_bytes.map(Bytes)),
                Opt(zram_free_bytes.map(Bytes)),
                Opt(psi_some_percent.map(Pct)),
                Opt(psi_full_percent.map(Pct))
            ),
            Event::PsiSampleRejected {
                computed_percent,
                window_ms,
                reason,
            } => write!(
                f,
                "Discarded PSI sample {} over {window_ms}ms: {reason}",
                Pct(*computed_percent)
            ),
            Event::Warn {
                metric,
                observed,
                threshold,
                unit,
                psi_signal,
                context,
            } => {
                write_breach(f, *metric, *observed, *threshold, *unit, *psi_signal)?;
                for b in context.iter().flatten() {
                    f.write_str("; ")?;
                    write_breach(f, b.metric, b.observed, b.threshold, b.unit, b.signal)?;
                }
                Ok(())
            }
            Event::WarnSuppressed {
                metric,
                next_allowed_in_ms,
            } => write!(
                f,
                "{} warning suppressed for another {next_allowed_in_ms}ms",
                metric_name(*metric)
            ),
            Event::PsiRearmed { latch, reason } => {
                let what = match latch {
                    PsiLatch::Warn => "warnings",
                    PsiLatch::Kill => "kills",
                };
                let why = match reason {
                    RearmReason::BelowReset => "pressure fell below the reset level",
                    RearmReason::CooldownElapsed => "cooldown elapsed",
                };
                write!(f, "PSI {what} re-armed: {why}")
            }
            Event::KillTriggered {
                seq,
                metric,
                observed,
                threshold,
                unit,
                psi_signal,
                target_free_bytes,
            } => {
                write!(f, "[#{seq}] ")?;
                write_breach(f, *metric, *observed, *threshold, *unit, *psi_signal)?;
                write!(f, ". Freeing {}", Bytes(*target_free_bytes))
            }
            Event::KillCandidate {
                seq,
                pid,
                name,
                match_index,
                score,
                rss_bytes,
                expected_free_bytes,
            } => write!(
                f,
                "[#{seq}] Selected {name} (PID {pid}), target #{}, score {score}, RSS {}, expected to free {}",
                Opt(*match_index),
                Bytes(*rss_bytes),
                Bytes(*expected_free_bytes)
            ),
            Event::KillSignal { seq, pid, signal } => {
                write!(f, "[#{seq}] Sent {signal} to PID {pid}")
            }
            Event::KillResult {
                seq,
                pid,
                name,
                outcome,
                elapsed_ms,
            } => {
                let how = match outcome {
                    KillOutcome::ExitedAfterTerm => "exited after SIGTERM",
                    KillOutcome::Killed => "killed with SIGKILL",
                    KillOutcome::AlreadyGone => "was already gone",
                };
                write!(f, "[#{seq}] {name} (PID {pid}) {how} in {elapsed_ms}ms")
            }
            Event::KillCandidateSkipped {
                seq,
                pid,
                reason,
                error,
            } => {
                let why = match reason {
                    SkipReason::PidReused => "PID was reused by another process",
                    SkipReason::IdentityUnverifiable => "could not verify process identity",
                    SkipReason::SignalFailed => "signal failed",
                };
                write!(f, "[#{seq}] Skipped PID {pid}: {why}")?;
                match error {
                    Some(e) => write!(f, " ({e})"),
                    None => Ok(()),
                }
            }
            Event::KillSequenceEnd {
                seq,
                outcome,
                killed_count,
                expected_freed_bytes,
                duration_ms,
            } => {
                let how = match outcome {
                    SequenceOutcome::TargetReached => "target reached",
                    SequenceOutcome::NoCandidates => "no eligible candidates left",
                    SequenceOutcome::TooManyFailures => "too many failures",
                };
                write!(
                    f,
                    "[#{seq}] Kill sequence ended: {how}. Stopped {killed_count} process(es), expected to free {} in {duration_ms}ms",
                    Bytes(*expected_freed_bytes)
                )
            }
        }
    }
}
