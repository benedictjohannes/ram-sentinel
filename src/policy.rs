//! Pure decision logic: given a snapshot of the system, warn, kill, or do nothing.

use crate::config::{KillUntil, MemoryLimits, RuntimeContext, Threshold};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    Ram,
    Swap,
    Zram,
    Psi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Bytes,
    Percent,
}

/// A threshold that was crossed. For RAM/swap/zram `observed` is what's free;
/// for PSI it's the stall percentage.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Breach {
    pub metric: Metric,
    pub observed: f64,
    pub threshold: f64,
    pub unit: Unit,
}

/// Free and total bytes of a memory pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub free: u64,
    pub total: u64,
}

impl Usage {
    pub fn free_percent(&self) -> f64 {
        if self.total == 0 {
            return 100.0;
        }
        self.free as f64 / self.total as f64 * 100.0
    }
}

/// One tick's readings. `psi_percent` is only present when a fresh PSI window closed this tick.
#[derive(Debug, Default, Clone, Copy)]
pub struct Snapshot {
    pub ram: Option<Usage>,
    pub swap: Option<Usage>,
    pub zram: Option<Usage>,
    pub psi_percent: Option<f64>,
    /// A PSI warning was already sent and pressure hasn't fallen below `warn_reset_percent`.
    pub psi_warn_latched: bool,
    /// A PSI kill already ran and pressure hasn't fallen below `kill_reset_percent` (or cooled down).
    pub psi_kill_latched: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    Normal,
    Warn(Breach),
    Kill {
        breach: Breach,
        target_free_bytes: u64,
    },
}

/// Any kill beats any warning; within each, metrics are checked RAM → swap → zram → PSI.
pub fn evaluate(ctx: &RuntimeContext, snap: &Snapshot) -> Verdict {
    let pools = [
        (Metric::Ram, ctx.ram, snap.ram),
        (Metric::Swap, ctx.swap, snap.swap),
        (Metric::Zram, ctx.zram, snap.zram),
    ];

    for (metric, limits, usage) in pools {
        let (Some(limits), Some(usage)) = (limits, usage) else {
            continue;
        };
        if usage.total == 0 {
            continue;
        }
        if let Some(breach) = limits.kill.and_then(|t| crossed(metric, t, usage)) {
            return Verdict::Kill {
                breach,
                target_free_bytes: memory_target(&limits, usage, ctx.kill_until),
            };
        }
    }
    if let (Some(psi), Some(pressure)) = (ctx.psi, snap.psi_percent)
        && !snap.psi_kill_latched
        && let Some((max, amount)) = psi.kill
        && pressure > max as f64
    {
        return Verdict::Kill {
            breach: psi_breach(pressure, max),
            target_free_bytes: amount,
        };
    }

    for (metric, limits, usage) in pools {
        let (Some(limits), Some(usage)) = (limits, usage) else {
            continue;
        };
        if usage.total == 0 {
            continue;
        }
        if let Some(breach) = limits.warn.and_then(|t| crossed(metric, t, usage)) {
            return Verdict::Warn(breach);
        }
    }
    if let (Some(psi), Some(pressure)) = (ctx.psi, snap.psi_percent)
        && !snap.psi_warn_latched
        && let Some(max) = psi.warn_percent
        && pressure > max as f64
    {
        return Verdict::Warn(psi_breach(pressure, max));
    }

    Verdict::Normal
}

fn crossed(metric: Metric, threshold: Threshold, usage: Usage) -> Option<Breach> {
    let (observed, limit, unit) = match threshold {
        Threshold::Bytes(b) => (usage.free as f64, b as f64, Unit::Bytes),
        Threshold::Percent(p) => (usage.free_percent(), p as f64, Unit::Percent),
    };
    (observed < limit).then_some(Breach {
        metric,
        observed,
        threshold: limit,
        unit,
    })
}

fn psi_breach(pressure: f64, max: f32) -> Breach {
    Breach {
        metric: Metric::Psi,
        observed: pressure,
        threshold: max as f64,
        unit: Unit::Percent,
    }
}

/// Bytes to free to get back to the kill level, or the warn level with `KillUntil::WarnThreshold`.
fn memory_target(limits: &MemoryLimits, usage: Usage, until: KillUntil) -> u64 {
    let kill_level = limits.kill.map_or(0, |t| t.to_bytes(usage.total));
    let level = match (until, limits.warn) {
        (KillUntil::WarnThreshold, Some(warn)) => kill_level.max(warn.to_bytes(usage.total)),
        _ => kill_level,
    };
    level.saturating_sub(usage.free).max(1)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PsiSample {
    Valid(f64),
    /// Physically impossible (well above 100%): a measurement glitch, not pressure.
    Rejected(f64),
}

/// Readings slightly above 100% happen when the system is fully stalled (timing jitter
/// between our clock and the kernel's); they are clamped. Beyond this, the sample is discarded.
const PSI_MAX_PLAUSIBLE: f64 = 110.0;

/// Pressure over a window: stall time growth (µs) / wall time (µs). `None` for an empty window.
pub fn psi_pressure(prev_total_us: u64, cur_total_us: u64, elapsed_us: u64) -> Option<PsiSample> {
    if elapsed_us == 0 {
        return None;
    }
    let pct = cur_total_us.saturating_sub(prev_total_us) as f64 / elapsed_us as f64 * 100.0;
    Some(if pct > PSI_MAX_PLAUSIBLE {
        PsiSample::Rejected(pct)
    } else {
        PsiSample::Valid(pct.min(100.0))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const GB: u64 = 1_000_000_000;

    fn ctx(toml_text: &str) -> RuntimeContext {
        toml::from_str::<Config>(toml_text)
            .unwrap()
            .build(32 * GB, || Ok(()))
            .unwrap()
    }

    fn ram(free: u64) -> Snapshot {
        Snapshot {
            ram: Some(Usage {
                free,
                total: 32 * GB,
            }),
            ..Default::default()
        }
    }

    const MINE: &str = "[ram]\nwarn_min_free_bytes = \"2000MB\"\nkill_min_free_bytes = \"1000MB\"\n\
[zram]\nwarn_min_free_percent = 5.0\n\
[psi]\nwarn_max_percent = 40.0\nkill_max_percent = 85.0\namount_to_free = \"500MB\"\n";

    #[test]
    fn ram_kill_frees_back_to_kill_level_by_default() {
        let v = evaluate(&ctx(MINE), &ram(GB / 4));
        let Verdict::Kill {
            breach,
            target_free_bytes,
        } = v
        else {
            panic!("{v:?}")
        };
        assert_eq!(breach.metric, Metric::Ram);
        assert_eq!(breach.unit, Unit::Bytes);
        assert_eq!(target_free_bytes, GB - GB / 4);
    }

    #[test]
    fn kill_until_warn_frees_past_warn_level() {
        let c = ctx(&format!("kill_until = \"warn_threshold\"\n{MINE}"));
        let Verdict::Kill {
            target_free_bytes, ..
        } = evaluate(&c, &ram(GB / 4))
        else {
            panic!()
        };
        assert_eq!(target_free_bytes, 2 * GB - GB / 4);
        // Without a warn threshold it falls back to the kill level.
        let c = ctx("kill_until = \"warn_threshold\"\n[ram]\nkill_min_free_percent = 5.0\n");
        let Verdict::Kill {
            target_free_bytes, ..
        } = evaluate(&c, &ram(GB))
        else {
            panic!()
        };
        assert_eq!(target_free_bytes, 32 * GB / 20 - GB);
    }

    #[test]
    fn warn_between_levels_and_normal_above() {
        assert!(
            matches!(evaluate(&ctx(MINE), &ram(GB * 3 / 2)), Verdict::Warn(b) if b.metric == Metric::Ram)
        );
        assert_eq!(evaluate(&ctx(MINE), &ram(3 * GB)), Verdict::Normal);
    }

    #[test]
    fn any_kill_beats_an_earlier_warning() {
        let snap = Snapshot {
            ram: Some(Usage {
                free: GB * 3 / 2,
                total: 32 * GB,
            }),
            psi_percent: Some(90.0),
            ..Default::default()
        };
        let Verdict::Kill {
            breach,
            target_free_bytes,
        } = evaluate(&ctx(MINE), &snap)
        else {
            panic!()
        };
        assert_eq!(breach.metric, Metric::Psi);
        assert_eq!(target_free_bytes, 500_000_000);
    }

    #[test]
    fn latched_psi_is_not_re_judged() {
        let psi = |kill, warn| Snapshot {
            psi_percent: Some(90.0),
            psi_kill_latched: kill,
            psi_warn_latched: warn,
            ..Default::default()
        };
        let c = ctx(MINE);
        assert!(matches!(evaluate(&c, &psi(false, false)), Verdict::Kill { .. }));
        // A latched kill falls back to the warning, which can itself be latched.
        assert!(matches!(evaluate(&c, &psi(true, false)), Verdict::Warn(b) if b.metric == Metric::Psi));
        assert_eq!(evaluate(&c, &psi(true, true)), Verdict::Normal);
        // The latches only cover PSI: memory pools still kill.
        let mut snap = psi(true, true);
        snap.ram = Some(Usage { free: GB / 4, total: 32 * GB });
        assert!(matches!(evaluate(&c, &snap), Verdict::Kill { breach, .. } if breach.metric == Metric::Ram));
    }

    #[test]
    fn zram_warns_on_percent_free() {
        let snap = Snapshot {
            ram: Some(Usage {
                free: 8 * GB,
                total: 32 * GB,
            }),
            zram: Some(Usage {
                free: GB,
                total: 32 * GB,
            }),
            ..Default::default()
        };
        assert!(
            matches!(evaluate(&ctx(MINE), &snap), Verdict::Warn(b) if b.metric == Metric::Zram && b.unit == Unit::Percent)
        );
    }

    #[test]
    fn missing_or_empty_pools_are_skipped() {
        let snap = Snapshot {
            ram: Some(Usage {
                free: 8 * GB,
                total: 32 * GB,
            }),
            zram: Some(Usage { free: 0, total: 0 }),
            ..Default::default()
        };
        assert_eq!(evaluate(&ctx(MINE), &snap), Verdict::Normal);
    }

    #[test]
    fn psi_only_judged_on_a_fresh_sample() {
        let snap = Snapshot {
            ram: Some(Usage {
                free: 8 * GB,
                total: 32 * GB,
            }),
            psi_percent: None,
            ..Default::default()
        };
        assert_eq!(evaluate(&ctx(MINE), &snap), Verdict::Normal);
    }

    #[test]
    fn psi_pressure_math() {
        // 2.5s stalled in a 10s window.
        assert_eq!(
            psi_pressure(1_000, 2_501_000, 10_000_000),
            Some(PsiSample::Valid(25.0))
        );
        // Jitter just above 100% is a full stall, not a glitch.
        assert_eq!(
            psi_pressure(0, 10_300_000, 10_000_000),
            Some(PsiSample::Valid(100.0))
        );
        // Far above 100% can't be real.
        assert!(
            matches!(psi_pressure(0, 30_000_000, 10_000_000), Some(PsiSample::Rejected(p)) if p > 290.0)
        );
        // Counter never goes backwards; if it appears to, treat as no stall.
        assert_eq!(
            psi_pressure(5_000, 4_000, 1_000_000),
            Some(PsiSample::Valid(0.0))
        );
        assert_eq!(psi_pressure(0, 1, 0), None);
    }
}
