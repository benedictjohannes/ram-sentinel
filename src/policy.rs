//! Pure decision logic: given a snapshot of the system, warn, kill, or do nothing.

use crate::config::{
    KillUntil, MemoryLimits, PercentBase, RamAccounting, RuntimeContext, Threshold,
};
use crate::procfs::{MemInfo, PsiTotals};
use serde::{Deserialize, Serialize};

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

/// Which kernel stall counter a PSI threshold watches.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PsiSignal {
    /// At least one task is stalled on memory: early, sensitive.
    #[default]
    Some,
    /// Every non-idle task is stalled at once: a real freeze. Never above `Some`.
    Full,
}

/// Stall percentages of both signals over the same window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiPressure {
    pub some: f64,
    pub full: f64,
}

impl PsiPressure {
    pub fn get(&self, signal: PsiSignal) -> f64 {
        match signal {
            PsiSignal::Some => self.some,
            PsiSignal::Full => self.full,
        }
    }
}

/// A threshold that was crossed. For RAM/swap/zram `observed` is what's free;
/// for PSI it's the stall percentage.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Breach {
    pub metric: Metric,
    pub observed: f64,
    pub threshold: f64,
    pub unit: Unit,
    /// Set for PSI breaches.
    #[serde(rename = "psi_signal", skip_serializing_if = "Option::is_none")]
    pub signal: Option<PsiSignal>,
}

/// A warning to send. A RAM warning carries the swap/zram warn levels crossed with it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Warning {
    pub breach: Breach,
    /// Swap, then zram.
    pub context: [Option<Breach>; 2],
}

impl Warning {
    fn alone(breach: Breach) -> Self {
        Warning {
            breach,
            context: [None; 2],
        }
    }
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

/// RAM as the policy sees it. Free is `MemAvailable` minus the share of `KReclaimable` not
/// counted as free. Total is the percent base, from undiscounted readings, so a percentage
/// means the same as in earlyoom whatever the ratio.
pub fn ram_usage(m: MemInfo, acc: RamAccounting) -> Usage {
    let uncounted = m.kreclaimable as f64 * (1.0 - acc.reclaimable_as_free_ratio as f64);
    Usage {
        free: m.available.saturating_sub(uncounted as u64),
        total: match acc.percent_base {
            PercentBase::UserMem => m.available.saturating_add(m.anon_pages),
            PercentBase::MemTotal => m.total,
        },
    }
}

/// One tick's readings. `psi` is only present when a fresh PSI window closed this tick.
#[derive(Debug, Default, Clone, Copy)]
pub struct Snapshot {
    pub ram: Option<Usage>,
    pub swap: Option<Usage>,
    pub zram: Option<Usage>,
    pub psi: Option<PsiPressure>,
    /// A PSI warning was already sent and pressure hasn't fallen below `warn_reset_percent`.
    pub psi_warn_latched: bool,
    /// A PSI kill already ran and pressure hasn't fallen below `kill_reset_percent` (or cooled down).
    pub psi_kill_latched: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    Normal,
    Warn(Warning),
    Kill {
        breach: Breach,
        target_free_bytes: u64,
    },
}

/// Kills: RAM (gated by swap/zram, see [`swap_gates_met`]) → PSI. Warnings: a RAM kill held back
/// by the gate → RAM → swap/zram set to `warn_independently` → PSI. Any kill beats any warning.
/// A RAM warning carries the swap/zram warn levels crossed with it as context: RAM is what the
/// user can act on, and a full swap alone says little (survivors' pages stay swapped out).
///
/// Swap and zram never kill on their own: a full swap with RAM to spare isn't an emergency, and
/// a kill can't empty it anyway (survivors' swapped pages stay put). Their kill levels instead
/// make a RAM kill wait until swap is exhausted too, as earlyoom does.
pub fn evaluate(ctx: &RuntimeContext, snap: &Snapshot) -> Verdict {
    let ram = ctx.ram.zip(snap.ram);

    let mut held_ram_kill = None;
    if let Some((limits, usage)) = ram
        && let Some(breach) = limits.kill.and_then(|t| crossed(Metric::Ram, t, usage))
    {
        if swap_gates_met(ctx, snap) {
            return Verdict::Kill {
                breach,
                target_free_bytes: memory_target(&limits, usage, ctx.kill_until),
            };
        }
        held_ram_kill = Some(breach);
    }
    if let (Some(psi), Some(reading)) = (ctx.psi, snap.psi)
        && !snap.psi_kill_latched
        && let Some((max, amount)) = psi.kill
        && let pressure = reading.get(psi.kill_signal)
        && pressure > max as f64
    {
        return Verdict::Kill {
            breach: psi_breach(pressure, max, psi.kill_signal),
            target_free_bytes: amount,
        };
    }

    let pools = [
        (Metric::Swap, ctx.swap, snap.swap),
        (Metric::Zram, ctx.zram, snap.zram),
    ]
    .map(|(metric, limits, usage)| {
        let (limits, usage) = limits.zip(usage)?;
        let breach = limits.warn.and_then(|t| crossed(metric, t, usage))?;
        (usage.total > 0).then_some((breach, limits.warn_independently))
    });
    let ram_warn = held_ram_kill
        .or_else(|| ram.and_then(|(l, u)| l.warn.and_then(|t| crossed(Metric::Ram, t, u))));
    if let Some(breach) = ram_warn {
        return Verdict::Warn(Warning {
            breach,
            context: pools.map(|p| p.map(|(b, _)| b)),
        });
    }
    if let Some((breach, _)) = pools.into_iter().flatten().find(|&(_, alone)| alone) {
        return Verdict::Warn(Warning::alone(breach));
    }
    if let (Some(psi), Some(reading)) = (ctx.psi, snap.psi)
        && !snap.psi_warn_latched
        && let Some(max) = psi.warn_percent
        && let pressure = reading.get(psi.warn_signal)
        && pressure > max as f64
    {
        return Verdict::Warn(Warning::alone(psi_breach(pressure, max, psi.warn_signal)));
    }

    Verdict::Normal
}

/// Every configured swap/zram kill level must be crossed too. A pool that can't be read or has
/// no active device counts as crossed: it can't absorb anything, and treating it as "plenty
/// free" would block RAM kills entirely.
fn swap_gates_met(ctx: &RuntimeContext, snap: &Snapshot) -> bool {
    [
        (Metric::Swap, ctx.swap, snap.swap),
        (Metric::Zram, ctx.zram, snap.zram),
    ]
    .into_iter()
    .all(
        |(metric, limits, usage)| match (limits.and_then(|l| l.kill), usage) {
            (None, _) | (Some(_), None) => true,
            (Some(_), Some(u)) if u.total == 0 => true,
            (Some(t), Some(u)) => crossed(metric, t, u).is_some(),
        },
    )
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
        signal: None,
    })
}

fn psi_breach(pressure: f64, max: f32, signal: PsiSignal) -> Breach {
    Breach {
        metric: Metric::Psi,
        observed: pressure,
        threshold: max as f64,
        unit: Unit::Percent,
        signal: Some(signal),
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

/// Both signals over one window, or `None` for an empty window. A glitch in either rejects the
/// whole sample (`full` can't exceed `some`), reported as its larger percentage.
pub fn psi_window(
    prev: PsiTotals,
    cur: PsiTotals,
    elapsed_us: u64,
) -> Option<Result<PsiPressure, f64>> {
    let some = psi_pressure(prev.some, cur.some, elapsed_us)?;
    let full = psi_pressure(prev.full, cur.full, elapsed_us)?;
    Some(match (some, full) {
        (PsiSample::Valid(some), PsiSample::Valid(full)) => Ok(PsiPressure { some, full }),
        (PsiSample::Rejected(a), PsiSample::Rejected(b)) => Err(a.max(b)),
        (PsiSample::Rejected(p), _) | (_, PsiSample::Rejected(p)) => Err(p),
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
            matches!(evaluate(&ctx(MINE), &ram(GB * 3 / 2)), Verdict::Warn(w) if w.breach.metric == Metric::Ram)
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
            psi: Some(PsiPressure {
                some: 90.0,
                full: 90.0,
            }),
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
            psi: Some(PsiPressure {
                some: 90.0,
                full: 90.0,
            }),
            psi_kill_latched: kill,
            psi_warn_latched: warn,
            ..Default::default()
        };
        let c = ctx(MINE);
        assert!(matches!(
            evaluate(&c, &psi(false, false)),
            Verdict::Kill { .. }
        ));
        // A latched kill falls back to the warning, which can itself be latched.
        assert!(
            matches!(evaluate(&c, &psi(true, false)), Verdict::Warn(w) if w.breach.metric == Metric::Psi)
        );
        assert_eq!(evaluate(&c, &psi(true, true)), Verdict::Normal);
        // The latches only cover PSI: memory pools still kill.
        let mut snap = psi(true, true);
        snap.ram = Some(Usage {
            free: GB / 4,
            total: 32 * GB,
        });
        assert!(
            matches!(evaluate(&c, &snap), Verdict::Kill { breach, .. } if breach.metric == Metric::Ram)
        );
    }

    #[test]
    fn each_level_reads_its_own_signal() {
        let c = ctx(
            "[psi]\nwarn_max_percent = 40.0\nkill_max_percent = 30.0\nkill_signal = \"full\"\namount_to_free = \"500MB\"\n",
        );
        let at = |some, full| Snapshot {
            psi: Some(PsiPressure { some, full }),
            ..Default::default()
        };
        // High `some` only warns; kill waits for `full`, even though its limit is lower.
        let Verdict::Warn(Warning { breach: b, .. }) = evaluate(&c, &at(90.0, 20.0)) else {
            panic!()
        };
        assert_eq!((b.observed, b.signal), (90.0, Some(PsiSignal::Some)));
        let Verdict::Kill { breach, .. } = evaluate(&c, &at(90.0, 35.0)) else {
            panic!()
        };
        assert_eq!(
            (breach.observed, breach.signal),
            (35.0, Some(PsiSignal::Full))
        );
        assert_eq!(evaluate(&c, &at(30.0, 5.0)), Verdict::Normal);
    }

    #[test]
    fn psi_window_rejects_a_glitch_in_either_signal() {
        let t = |some, full| PsiTotals { some, full };
        assert_eq!(
            psi_window(t(0, 0), t(2_500_000, 1_000_000), 10_000_000),
            Some(Ok(PsiPressure {
                some: 25.0,
                full: 10.0
            }))
        );
        assert_eq!(
            psi_window(t(0, 0), t(1_000_000, 30_000_000), 10_000_000),
            Some(Err(300.0))
        );
        assert_eq!(psi_window(t(0, 0), t(1, 1), 0), None);
    }

    fn usage(free: u64) -> Option<Usage> {
        Some(Usage {
            free,
            total: 32 * GB,
        })
    }

    #[test]
    fn swap_warnings_need_ram_pressure_unless_independent() {
        // RAM is fine, zram slots are nearly full: not worth a warning by default.
        let snap = Snapshot {
            ram: usage(8 * GB),
            zram: usage(GB),
            ..Default::default()
        };
        assert_eq!(evaluate(&ctx(MINE), &snap), Verdict::Normal);
        let independent = MINE.replace("[zram]\n", "[zram]\nwarn_independently = true\n");
        let Verdict::Warn(w) = evaluate(&ctx(&independent), &snap) else {
            panic!()
        };
        assert_eq!(
            (w.breach.metric, w.breach.unit),
            (Metric::Zram, Unit::Percent)
        );
        // With RAM low too, RAM is reported and the zram breach rides along, in either mode.
        let snap = Snapshot {
            ram: usage(GB * 3 / 2),
            ..snap
        };
        for c in [ctx(MINE), ctx(&independent)] {
            let Verdict::Warn(w) = evaluate(&c, &snap) else {
                panic!()
            };
            assert_eq!(w.breach.metric, Metric::Ram);
            assert_eq!(
                w.context.map(|b| b.map(|b| b.metric)),
                [None, Some(Metric::Zram)]
            );
        }
    }

    fn acc(percent_base: PercentBase, reclaimable_as_free_ratio: f32) -> RamAccounting {
        RamAccounting {
            percent_base,
            reclaimable_as_free_ratio,
        }
    }

    #[test]
    fn ram_percent_base_follows_config() {
        let m = MemInfo {
            total: 32 * GB,
            available: GB,
            anon_pages: 15 * GB,
            kreclaimable: 0,
        };
        assert_eq!(ram_usage(m, acc(PercentBase::MemTotal, 1.0)).total, 32 * GB);
        assert_eq!(ram_usage(m, acc(PercentBase::UserMem, 1.0)).total, 16 * GB);
        // 5% of a 16 GB base is 0.8 GB: 1 GB available is above it; of MemTotal (1.6 GB) it's below.
        let c = |base| {
            ctx(&format!(
                "[ram]\nkill_min_free_percent = 5.0\npercent_base = \"{base}\"\n"
            ))
        };
        let snap = |base| Snapshot {
            ram: Some(ram_usage(m, acc(base, 1.0))),
            ..Default::default()
        };
        assert_eq!(
            evaluate(&c("user_mem"), &snap(PercentBase::UserMem)),
            Verdict::Normal
        );
        assert!(matches!(
            evaluate(&c("mem_total"), &snap(PercentBase::MemTotal)),
            Verdict::Kill { .. }
        ));
    }

    #[test]
    fn reclaimable_ratio_discounts_free_but_not_the_base() {
        // 2026-12-09 03:56, just before the kernel OOM killer: ~1.03 GB available,
        // ~0.93 GB of it reclaimable slab, ~15.8 GB anon.
        let m = MemInfo {
            total: 32 * GB,
            available: 1_030_000_000,
            anon_pages: 15_800_000_000,
            kreclaimable: 930_000_000,
        };
        let u = |ratio| ram_usage(m, acc(PercentBase::UserMem, ratio));
        assert_eq!(u(1.0).free, 1_030_000_000);
        assert_eq!(u(0.25).free, 1_030_000_000 - 697_500_000);
        assert_eq!(u(0.0).free, 100_000_000);
        assert_eq!(u(0.0).total, u(1.0).total);
        // The old 1000MB kill level: plain MemAvailable misses it, the default ratio catches it.
        let c = ctx("[ram]\nkill_min_free_bytes = \"1000MB\"\n");
        let at = |ratio| Snapshot {
            ram: Some(u(ratio)),
            ..Default::default()
        };
        assert_eq!(evaluate(&c, &at(1.0)), Verdict::Normal);
        assert!(matches!(evaluate(&c, &at(0.25)), Verdict::Kill { .. }));
        // More reclaimable than available can't go below zero.
        let tiny = MemInfo {
            available: GB / 2,
            ..m
        };
        assert_eq!(ram_usage(tiny, acc(PercentBase::UserMem, 0.0)).free, 0);
    }

    const GATED: &str = "[ram]\nwarn_min_free_bytes = \"2000MB\"\nkill_min_free_bytes = \"1000MB\"\n\
[swap]\nkill_min_free_percent = 10.0\n[zram]\nkill_min_free_percent = 10.0\n";

    #[test]
    fn ram_kill_waits_for_every_swap_kill_level() {
        let c = ctx(GATED);
        let at = |ram_free, swap_free, zram_free| Snapshot {
            ram: usage(ram_free),
            swap: usage(swap_free),
            zram: usage(zram_free),
            ..Default::default()
        };
        // Full swap alone never kills.
        assert_eq!(evaluate(&c, &at(8 * GB, 0, 0)), Verdict::Normal);
        // RAM critical but zram still has room: held back, reported as a RAM warning at the kill level.
        let Verdict::Warn(Warning { breach: b, .. }) = evaluate(&c, &at(GB / 2, 0, 16 * GB)) else {
            panic!()
        };
        assert_eq!((b.metric, b.threshold), (Metric::Ram, GB as f64));
        // Everything exhausted: kill, sized against RAM.
        let Verdict::Kill {
            breach,
            target_free_bytes,
        } = evaluate(&c, &at(GB / 2, 0, 0))
        else {
            panic!()
        };
        assert_eq!((breach.metric, target_free_bytes), (Metric::Ram, GB / 2));
    }

    #[test]
    fn absent_or_unreadable_swap_does_not_block_ram_kills() {
        let c = ctx(GATED);
        let no_device = Snapshot {
            ram: usage(GB / 2),
            swap: Some(Usage { free: 0, total: 0 }),
            zram: None,
            ..Default::default()
        };
        assert!(matches!(evaluate(&c, &no_device), Verdict::Kill { .. }));
    }

    #[test]
    fn absent_pools_do_not_warn() {
        let independent = MINE.replace("[zram]\n", "[zram]\nwarn_independently = true\n");
        let snap = Snapshot {
            ram: usage(8 * GB),
            zram: Some(Usage { free: 0, total: 0 }),
            ..Default::default()
        };
        assert_eq!(evaluate(&ctx(&independent), &snap), Verdict::Normal);
    }

    #[test]
    fn psi_only_judged_on_a_fresh_sample() {
        let snap = Snapshot {
            ram: Some(Usage {
                free: 8 * GB,
                total: 32 * GB,
            }),
            psi: None,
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
