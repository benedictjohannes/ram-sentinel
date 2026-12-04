//! Reads the system into a [`Snapshot`] each tick and keeps the little state that needs:
//! the PSI baseline and the warning debounce.

use crate::config::RuntimeContext;
use crate::events::{Event, LogLevel};
use crate::logging;
use crate::policy::{self, Metric, PsiSample, Snapshot, Usage};
use crate::procfs::{self, ProcReader};
use std::time::Instant;

const PSI_PATH: &str = "/proc/pressure/memory";

pub struct Monitor {
    reader: ProcReader,
    /// Stall total (µs) and the instant it was read.
    psi_baseline: Option<(u64, Instant)>,
    last_psi: Option<(f64, u64)>,
    last_warn: Option<Instant>,
    meminfo_failed_reported: bool,
    swaps_failed_reported: bool,
}

impl Monitor {
    pub fn new(ctx: &RuntimeContext) -> Self {
        let mut monitor = Self {
            reader: ProcReader::new(16 * 1024),
            psi_baseline: None,
            last_psi: None,
            last_warn: None,
            meminfo_failed_reported: false,
            swaps_failed_reported: false,
        };
        if ctx.psi.is_some() {
            monitor.reset_psi_baseline();
        }
        monitor
    }

    pub fn sample(&mut self, ctx: &RuntimeContext) -> Snapshot {
        let mut snap = Snapshot::default();

        if ctx.ram.is_some() {
            match self
                .reader
                .read("/proc/meminfo")
                .ok()
                .and_then(procfs::parse_meminfo)
            {
                Some(m) => {
                    snap.ram = Some(Usage {
                        free: m.available,
                        total: m.total,
                    })
                }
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
                }
                None => report_once(
                    &mut self.swaps_failed_reported,
                    "Cannot read /proc/swaps or its format is unexpected; swap/zram checks skipped.",
                ),
            }
        }

        if let Some(psi) = ctx.psi {
            snap.psi_percent = self.sample_psi(psi.check_interval_ms);
        }

        if logging::level() >= LogLevel::Debug {
            logging::emit(&Event::Sample {
                ram_free_bytes: snap.ram.map(|u| u.free),
                ram_free_percent: snap.ram.map(|u| u.free_percent()),
                swap_free_bytes: snap.swap.map(|u| u.free),
                swap_free_percent: snap.swap.map(|u| u.free_percent()),
                zram_free_bytes: snap.zram.map(|u| u.free),
                zram_free_percent: snap.zram.map(|u| u.free_percent()),
                psi_some_percent: self.last_psi.map(|(p, _)| p),
                psi_window_ms: self.last_psi.map(|(_, w)| w),
            });
        }
        snap
    }

    /// Returns a pressure reading when a full window has elapsed, `None` otherwise.
    fn sample_psi(&mut self, interval_ms: u64) -> Option<f64> {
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
            .and_then(procfs::parse_psi_some_total)?;
        // Timestamp right after the read: anything between the clock and the read (including
        // our own stalls under pressure) would skew the window.
        let now = Instant::now();
        self.psi_baseline = Some((total, now));

        let window = now.duration_since(prev_at);
        let window_ms = window.as_millis() as u64;
        match policy::psi_pressure(prev_total, total, window.as_micros() as u64)? {
            PsiSample::Valid(pct) => {
                self.last_psi = Some((pct, window_ms));
                Some(pct)
            }
            PsiSample::Rejected(pct) => {
                logging::emit(&Event::PsiSampleRejected {
                    computed_percent: pct,
                    window_ms,
                    reason: "stall time exceeds wall time",
                });
                None
            }
        }
    }

    /// Starts a fresh PSI window, e.g. after a kill so pre-kill stalls don't trigger another one.
    pub fn reset_psi_baseline(&mut self) {
        self.psi_baseline = self
            .reader
            .read(PSI_PATH)
            .ok()
            .and_then(procfs::parse_psi_some_total)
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
