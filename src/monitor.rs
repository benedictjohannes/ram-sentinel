//! Reads the system into a [`Snapshot`] each tick and keeps the little state that needs:
//! the PSI baseline and the warning debounce.

use crate::config::{PsiLimits, RuntimeContext};
use crate::events::{Event, LogLevel, PsiLatch, RearmReason};
use crate::logging;
use crate::policy::{self, Metric, PsiPressure, Snapshot, Usage};
use crate::procfs::{self, ProcReader, PsiTotals};
use std::time::Instant;

const PSI_PATH: &str = "/proc/pressure/memory";

pub struct Monitor {
    reader: ProcReader,
    /// Stall totals (µs) and the instant they were read.
    psi_baseline: Option<(PsiTotals, Instant)>,
    last_psi: Option<(PsiPressure, u64)>,
    last_warn: Option<Instant>,
    psi_warn_latched: bool,
    /// When the PSI kill latch was set; `Some` means latched.
    psi_kill_latched_at: Option<Instant>,
    meminfo_failed_reported: bool,
    swaps_failed_reported: bool,
    /// Swap/zram is configured but has no active device; reported on each change.
    swap_absent: bool,
    zram_absent: bool,
}

impl Monitor {
    pub fn new(ctx: &RuntimeContext) -> Self {
        let mut monitor = Self {
            reader: ProcReader::new(16 * 1024),
            psi_baseline: None,
            last_psi: None,
            last_warn: None,
            psi_warn_latched: false,
            psi_kill_latched_at: None,
            meminfo_failed_reported: false,
            swaps_failed_reported: false,
            swap_absent: false,
            zram_absent: false,
        };
        if ctx.psi.is_some() {
            monitor.reset_psi_baseline();
        }
        monitor
    }

    pub fn sample(&mut self, ctx: &RuntimeContext) -> Snapshot {
        let mut snap = Snapshot::default();
        let mut meminfo = None;

        if ctx.ram.is_some() {
            meminfo = self
                .reader
                .read("/proc/meminfo")
                .ok()
                .and_then(procfs::parse_meminfo);
            match meminfo {
                Some(m) => snap.ram = Some(policy::ram_usage(m, ctx.ram_accounting)),
                None => report_once(
                    &mut self.meminfo_failed_reported,
                    "Cannot read /proc/meminfo; RAM checks skipped.",
                ),
            }
        }

        if ctx.swap.is_some() || ctx.zram.is_some() {
            match self
                .reader
                .read("/proc/swaps")
                .ok()
                .and_then(procfs::parse_swaps)
            {
                Some(t) => {
                    snap.swap = ctx.swap.map(|_| Usage {
                        free: t.disk_free,
                        total: t.disk_total,
                    });
                    snap.zram = ctx.zram.map(|_| Usage {
                        free: t.zram_free,
                        total: t.zram_total,
                    });
                    report_presence(&mut self.swap_absent, "swap", snap.swap);
                    report_presence(&mut self.zram_absent, "zram", snap.zram);
                }
                None => report_once(
                    &mut self.swaps_failed_reported,
                    "Cannot read /proc/swaps or its format is unexpected; swap/zram checks skipped.",
                ),
            }
        }

        if let Some(psi) = ctx.psi {
            snap.psi = self.sample_psi(psi.check_interval_ms);
            self.rearm_psi(&psi, snap.psi);
            snap.psi_warn_latched = self.psi_warn_latched;
            snap.psi_kill_latched = self.psi_kill_latched_at.is_some();
        }

        if logging::level() >= LogLevel::Debug {
            logging::emit(&Event::Sample {
                ram_free_bytes: snap.ram.map(|u| u.free),
                ram_free_percent: snap.ram.map(|u| u.free_percent()),
                ram_total_bytes: snap.ram.map(|u| u.total),
                ram_percent_base: snap.ram.map(|_| ctx.ram_accounting.percent_base),
                ram_kreclaimable_bytes: meminfo.map(|m| m.kreclaimable),
                ram_reclaimable_as_free_ratio: snap
                    .ram
                    .map(|_| ctx.ram_accounting.reclaimable_as_free_ratio),
                swap_free_bytes: snap.swap.map(|u| u.free),
                swap_free_percent: snap.swap.map(|u| u.free_percent()),
                zram_free_bytes: snap.zram.map(|u| u.free),
                zram_free_percent: snap.zram.map(|u| u.free_percent()),
                psi_some_percent: self.last_psi.map(|(p, _)| p.some),
                psi_full_percent: self.last_psi.map(|(p, _)| p.full),
                psi_window_ms: self.last_psi.map(|(_, w)| w),
            });
        }
        snap
    }

    /// Returns a pressure reading when a full window has elapsed, `None` otherwise.
    fn sample_psi(&mut self, interval_ms: u64) -> Option<PsiPressure> {
        let Some((prev_total, prev_at)) = self.psi_baseline else {
            self.reset_psi_baseline();
            return None;
        };
        if (prev_at.elapsed().as_millis() as u64) < interval_ms {
            return None;
        }
        let total = self
            .reader
            .read(PSI_PATH)
            .ok()
            .and_then(procfs::parse_psi_totals)?;
        // Timestamp right after the read: anything between the clock and the read (including
        // our own stalls under pressure) would skew the window.
        let now = Instant::now();
        self.psi_baseline = Some((total, now));

        let window = now.duration_since(prev_at);
        let window_ms = window.as_millis() as u64;
        match policy::psi_window(prev_total, total, window.as_micros() as u64)? {
            Ok(pressure) => {
                self.last_psi = Some((pressure, window_ms));
                Some(pressure)
            }
            Err(pct) => {
                logging::emit(&Event::PsiSampleRejected {
                    computed_percent: pct,
                    window_ms,
                    reason: "stall time exceeds wall time",
                });
                None
            }
        }
    }

    /// Releases the PSI latches: warnings when pressure drops below `warn_reset_percent`, kills
    /// when it drops below `kill_reset_percent` or `kill_cooldown_ms` passes first (so sustained
    /// pressure that a kill didn't relieve is acted on again rather than ignored forever).
    fn rearm_psi(&mut self, psi: &PsiLimits, pressure: Option<PsiPressure>) {
        if self.psi_warn_latched
            && let (Some(p), Some(reset)) = (pressure, psi.warn_reset_percent)
            && p.get(psi.warn_signal) < reset as f64
        {
            self.psi_warn_latched = false;
            logging::emit(&Event::PsiRearmed {
                latch: PsiLatch::Warn,
                reason: RearmReason::BelowReset,
            });
        }
        if let Some(since) = self.psi_kill_latched_at {
            let reason = if let (Some(p), Some(reset)) = (pressure, psi.kill_reset_percent)
                && p.get(psi.kill_signal) < reset as f64
            {
                Some(RearmReason::BelowReset)
            } else if since.elapsed().as_millis() as u64 >= psi.kill_cooldown_ms {
                Some(RearmReason::CooldownElapsed)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.psi_kill_latched_at = None;
                logging::emit(&Event::PsiRearmed {
                    latch: PsiLatch::Kill,
                    reason,
                });
            }
        }
    }

    pub fn latch_psi_warn(&mut self) {
        self.psi_warn_latched = true;
    }

    /// Also latches the warning: a kill notification just went out.
    pub fn latch_psi_kill(&mut self) {
        self.psi_warn_latched = true;
        self.psi_kill_latched_at = Some(Instant::now());
    }

    /// Starts a fresh PSI window, e.g. after a kill so pre-kill stalls don't trigger another one.
    pub fn reset_psi_baseline(&mut self) {
        self.psi_baseline = self
            .reader
            .read(PSI_PATH)
            .ok()
            .and_then(procfs::parse_psi_totals)
            .map(|total| (total, Instant::now()));
    }

    /// Debounces user-facing warnings to one per `warn_reset_ms`.
    pub fn try_warn(&mut self, ctx: &RuntimeContext, metric: Metric) -> bool {
        let now = Instant::now();
        if let Some(last) = self.last_warn {
            let since = now.duration_since(last).as_millis() as u64;
            if since < ctx.warn_reset_ms {
                logging::emit(&Event::WarnSuppressed {
                    metric,
                    next_allowed_in_ms: ctx.warn_reset_ms - since,
                });
                return false;
            }
        }
        self.last_warn = Some(now);
        true
    }
}

fn report_once(reported: &mut bool, text: &str) {
    if !*reported {
        *reported = true;
        logging::log(LogLevel::Error, text);
    }
}

/// Logs when a configured pool's device disappears (and comes back): without one, its kill
/// level no longer holds RAM kills back and its warnings stop.
fn report_presence(absent: &mut bool, name: &str, usage: Option<Usage>) {
    let Some(usage) = usage else { return };
    let now_absent = usage.total == 0;
    if now_absent == *absent {
        return;
    }
    *absent = now_absent;
    if now_absent {
        logging::log(
            LogLevel::Warn,
            &format!(
                "[{name}] is configured but no {name} device is active; its levels are ignored (no warnings, RAM kills don't wait for it)."
            ),
        );
    } else {
        logging::log(LogLevel::Info, &format!("A {name} device is active again."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PsiSignal;

    fn limits(cooldown_ms: u64) -> PsiLimits {
        PsiLimits {
            warn_percent: Some(40.0),
            kill: Some((80.0, 1)),
            check_interval_ms: 10_000,
            warn_signal: PsiSignal::Some,
            kill_signal: PsiSignal::Some,
            warn_reset_percent: Some(20.0),
            kill_reset_percent: Some(60.0),
            kill_cooldown_ms: cooldown_ms,
        }
    }

    fn p(pct: f64) -> Option<PsiPressure> {
        Some(PsiPressure {
            some: pct,
            full: pct,
        })
    }

    fn monitor() -> Monitor {
        Monitor {
            reader: ProcReader::new(1024),
            psi_baseline: None,
            last_psi: None,
            last_warn: None,
            psi_warn_latched: false,
            psi_kill_latched_at: None,
            meminfo_failed_reported: false,
            swaps_failed_reported: false,
            swap_absent: false,
            zram_absent: false,
        }
    }

    #[test]
    fn latches_release_only_below_their_reset_level() {
        let psi = limits(60_000);
        let mut m = monitor();
        m.latch_psi_kill();

        // Between the levels: the warn latch needs < 20, the kill latch < 60.
        m.rearm_psi(&psi, p(65.0));
        assert!(m.psi_warn_latched && m.psi_kill_latched_at.is_some());
        m.rearm_psi(&psi, None);
        assert!(m.psi_kill_latched_at.is_some());
        m.rearm_psi(&psi, p(59.0));
        assert!(m.psi_warn_latched && m.psi_kill_latched_at.is_none());
        m.rearm_psi(&psi, p(19.0));
        assert!(!m.psi_warn_latched);
    }

    #[test]
    fn each_latch_follows_its_own_signal() {
        let psi = PsiLimits {
            kill_signal: PsiSignal::Full,
            ..limits(60_000)
        };
        let mut m = monitor();
        m.latch_psi_kill();
        // `some` is calm but `full` (the kill signal) is still high: kill latch holds,
        // while the warn latch (on `some`) releases.
        m.rearm_psi(
            &psi,
            Some(PsiPressure {
                some: 10.0,
                full: 70.0,
            }),
        );
        assert!(m.psi_kill_latched_at.is_some() && !m.psi_warn_latched);
        m.rearm_psi(
            &psi,
            Some(PsiPressure {
                some: 90.0,
                full: 50.0,
            }),
        );
        assert!(m.psi_kill_latched_at.is_none());
    }

    #[test]
    fn kill_latch_expires_when_pressure_never_recovers() {
        let mut m = monitor();
        m.latch_psi_kill();
        m.rearm_psi(&limits(60_000), p(95.0));
        assert!(m.psi_kill_latched_at.is_some());
        m.rearm_psi(&limits(0), p(95.0));
        assert!(m.psi_kill_latched_at.is_none());
    }
}
