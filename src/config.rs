//! Configuration: the TOML shape users write ([`Config`]), validated once into the
//! [`RuntimeContext`] the daemon runs with.

use crate::config_error::ConfigError;
use crate::policy::PsiSignal;
use crate::procfs;
use crate::targeting::{self, Targets};
use byte_unit::Byte;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fs;
use std::path::{Path, PathBuf};

const INTERVAL_RANGE: (u64, u64) = (100, 300_000);
const WARN_RESET_RANGE: (u64, u64) = (1_000, 86_400_000);
const SIGTERM_WAIT_RANGE: (u64, u64) = (0, 60_000);
const PSI_COOLDOWN_RANGE: (u64, u64) = (0, 3_600_000);
const DEFAULT_PSI_COOLDOWN_MS: u64 = 30_000;
const PSI_PATH: &str = "/proc/pressure/memory";

/// A byte size written as a string such as `"500MB"` or `"1.5GiB"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Byte::parse_str(&s, true)
            .map(|b| ByteSize(b.as_u64()))
            .map_err(|e| serde::de::Error::custom(format!("invalid size '{s}': {e}")))
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Exact unit, so the printed value parses back to the same number of bytes.
        s.serialize_str(&format!("{:-#}", Byte::from_u64(self.0)))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub psi: Option<PsiConfig>,
    pub ram: Option<MemoryConfig>,
    pub swap: Option<MemoryConfig>,
    pub zram: Option<MemoryConfig>,

    #[serde(default = "default_interval")]
    pub check_interval_ms: u64,
    #[serde(default = "default_warn_reset")]
    pub warn_reset_ms: u64,
    #[serde(default = "default_sigterm_wait")]
    pub sigterm_wait_ms: u64,

    #[serde(default = "default_ignore_targets")]
    pub ignore_targets: Vec<String>,
    #[serde(default = "default_kill_targets")]
    pub kill_targets: Vec<String>,
    #[serde(default)]
    pub kill_strategy: KillStrategy,
    #[serde(default)]
    pub allow_kill_outside_targets: bool,
    #[serde(default)]
    pub kill_until: KillUntil,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    pub warn_min_free_bytes: Option<ByteSize>,
    pub warn_min_free_percent: Option<f32>,
    pub kill_min_free_bytes: Option<ByteSize>,
    pub kill_min_free_percent: Option<f32>,
    /// `[swap]`/`[zram]` only: warn even while RAM is above its warn level (default false).
    pub warn_independently: Option<bool>,
    /// `[ram]` only: what `*_min_free_percent` is a percentage of (default `user_mem`).
    pub percent_base: Option<PercentBase>,
    /// `[ram]` only: share of `KReclaimable` counted as free (default 0.25).
    pub reclaimable_as_free_ratio: Option<f32>,
}

/// The total a RAM percentage is taken of. Byte thresholds ignore it.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PercentBase {
    /// `MemAvailable + AnonPages`, as earlyoom: memory userspace could have. Kernel memory
    /// (the zram pool, slab, GPU buffers, page tables) doesn't count, so the base shrinks
    /// as it grows.
    #[default]
    UserMem,
    /// `MemTotal`: a fixed base, so a percentage always means the same number of bytes.
    MemTotal,
}

/// `MemAvailable` counts reclaimable kernel caches (`KReclaimable`) as free, but under a fast
/// ramp with swap full the kernel can't shrink them in time: in the 2026-12-09 drill the OOM
/// killer fired with MemAvailable at ~1.03 GB, ~0.93 GB of it reclaimable slab.
pub const DEFAULT_RECLAIMABLE_AS_FREE_RATIO: f32 = 0.25;

/// How RAM readings are turned into free/total.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RamAccounting {
    pub percent_base: PercentBase,
    /// Share of `KReclaimable` counted as free: 1.0 is plain `MemAvailable`, 0.0 none of it.
    pub reclaimable_as_free_ratio: f32,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct PsiConfig {
    pub warn_max_percent: Option<f32>,
    pub kill_max_percent: Option<f32>,
    /// Stall counter `warn_max_percent` applies to (default `some`).
    pub warn_signal: Option<PsiSignal>,
    /// Stall counter `kill_max_percent` applies to (default `some`).
    pub kill_signal: Option<PsiSignal>,
    pub amount_to_free: Option<ByteSize>,
    pub check_interval_ms: Option<u64>,
    /// After a PSI warning, the next one waits until pressure falls below this.
    /// Must be below `warn_max_percent`; defaults to half of it.
    pub warn_reset_percent: Option<f32>,
    /// After a PSI kill, the next one waits until pressure falls below this (or the cooldown ends).
    /// Must be above `warn_max_percent` and below `kill_max_percent`; defaults to their midpoint.
    pub kill_reset_percent: Option<f32>,
    /// Longest a PSI kill stays disarmed when pressure never falls below `kill_reset_percent`.
    pub kill_cooldown_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KillStrategy {
    LargestRss,
    #[default]
    HighestOomScore,
}

/// How much a RAM-triggered kill sequence frees.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KillUntil {
    /// Free just enough to get back above the kill threshold.
    #[default]
    KillThreshold,
    /// Free enough to get back above the warn threshold (falls back to the kill threshold
    /// when no warn threshold is set).
    WarnThreshold,
}

fn default_interval() -> u64 {
    1000
}
fn default_warn_reset() -> u64 {
    30_000
}
fn default_sigterm_wait() -> u64 {
    5000
}
fn default_kill_targets() -> Vec<String> {
    vec!["type=renderer".into(), "-contentproc".into()]
}
fn default_ignore_targets() -> Vec<String> {
    vec!["ram-sentinel".into()]
}

/// A threshold after applying the strict-priority rule (bytes override percent).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Threshold {
    Bytes(u64),
    Percent(f32),
}

impl Threshold {
    pub fn to_bytes(self, total: u64) -> u64 {
        match self {
            Threshold::Bytes(b) => b,
            Threshold::Percent(p) => (total as f64 * p as f64 / 100.0) as u64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryLimits {
    pub warn: Option<Threshold>,
    /// For swap/zram, not a trigger of its own: a RAM kill also waits for this level.
    pub kill: Option<Threshold>,
    /// Swap/zram only: warn regardless of RAM. Otherwise a swap/zram warning needs RAM's too.
    pub warn_independently: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiLimits {
    pub warn_percent: Option<f32>,
    /// Kill threshold and how much to free when it is crossed.
    pub kill: Option<(f32, u64)>,
    pub check_interval_ms: u64,
    pub warn_signal: PsiSignal,
    pub kill_signal: PsiSignal,
    /// Set whenever `warn_percent` is.
    pub warn_reset_percent: Option<f32>,
    /// Set whenever `kill` is.
    pub kill_reset_percent: Option<f32>,
    pub kill_cooldown_ms: u64,
}

pub struct RuntimeContext {
    pub ram: Option<MemoryLimits>,
    pub swap: Option<MemoryLimits>,
    pub zram: Option<MemoryLimits>,
    pub psi: Option<PsiLimits>,
    pub check_interval_ms: u64,
    pub warn_reset_ms: u64,
    pub sigterm_wait_ms: u64,
    pub kill_strategy: KillStrategy,
    pub kill_until: KillUntil,
    pub ram_accounting: RamAccounting,
    pub targets: Targets,
}

impl RuntimeContext {
    pub fn metrics_enabled(&self) -> Vec<&'static str> {
        [
            ("ram", self.ram.is_some()),
            ("swap", self.swap.is_some()),
            ("zram", self.zram.is_some()),
            ("psi", self.psi.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect()
    }

    /// Swap/zram kill levels gate RAM kills, and only PSI can catch a RAM crisis they hold back.
    pub fn ram_kill_gated_without_psi_kill(&self) -> bool {
        let gated = [self.swap, self.zram]
            .iter()
            .flatten()
            .any(|l| l.kill.is_some());
        gated && self.psi.is_none_or(|p| p.kill.is_none())
    }
}

/// Where the configuration came from, for the startup log.
pub enum ConfigSource {
    File(PathBuf),
    Defaults,
}

impl Config {
    pub fn sane_defaults() -> Config {
        Config {
            psi: None,
            ram: Some(MemoryConfig {
                warn_min_free_percent: Some(15.0),
                kill_min_free_percent: Some(10.0),
                percent_base: Some(PercentBase::default()),
                reclaimable_as_free_ratio: Some(DEFAULT_RECLAIMABLE_AS_FREE_RATIO),
                ..Default::default()
            }),
            swap: None,
            zram: None,
            check_interval_ms: default_interval(),
            warn_reset_ms: default_warn_reset(),
            sigterm_wait_ms: default_sigterm_wait(),
            ignore_targets: default_ignore_targets(),
            kill_targets: default_kill_targets(),
            kill_strategy: KillStrategy::default(),
            allow_kill_outside_targets: false,
            kill_until: KillUntil::default(),
        }
    }

    /// Loads the explicit path, or `$XDG_CONFIG_HOME/ram-sentinel.toml`, or the defaults.
    pub fn load(cli_path: Option<PathBuf>) -> Result<(Config, ConfigSource), ConfigError> {
        let path = match cli_path {
            Some(p) if !p.exists() => return Err(ConfigError::ConfigFileNotFound(p)),
            Some(p) => Some(p),
            None => directories::BaseDirs::new()
                .map(|b| b.config_dir().join("ram-sentinel.toml"))
                .filter(|p| p.exists()),
        };
        match path {
            Some(p) => Ok((Self::parse_file(&p)?, ConfigSource::File(p))),
            None => Ok((Self::sane_defaults(), ConfigSource::Defaults)),
        }
    }

    fn parse_file(path: &Path) -> Result<Config, ConfigError> {
        let text =
            fs::read_to_string(path).map_err(|e| ConfigError::FileRead(path.to_path_buf(), e))?;
        toml::from_str(&text).map_err(|e| ConfigError::FileParse(path.to_path_buf(), e.to_string()))
    }

    /// Validates everything and builds the runtime context. `total_ram` bounds `amount_to_free`;
    /// `psi_available` is checked only when PSI is configured.
    pub fn build(
        self,
        total_ram: u64,
        psi_available: impl FnOnce() -> Result<(), String>,
    ) -> Result<RuntimeContext, ConfigError> {
        check_range("check_interval_ms", self.check_interval_ms, INTERVAL_RANGE)?;
        check_range("warn_reset_ms", self.warn_reset_ms, WARN_RESET_RANGE)?;
        check_range("sigterm_wait_ms", self.sigterm_wait_ms, SIGTERM_WAIT_RANGE)?;

        if self
            .ram
            .as_ref()
            .is_some_and(|r| r.warn_independently.is_some())
        {
            return Err(ConfigError::RamGate(
                "warn_independently only applies to [swap] and [zram]".into(),
            ));
        }
        for (section, cfg) in [("swap", &self.swap), ("zram", &self.zram)] {
            if let Some(c) = cfg
                && let Some(key) = [
                    ("percent_base", c.percent_base.is_some()),
                    (
                        "reclaimable_as_free_ratio",
                        c.reclaimable_as_free_ratio.is_some(),
                    ),
                ]
                .into_iter()
                .find_map(|(key, set)| set.then_some(key))
            {
                return Err(ConfigError::RamGate(format!(
                    "{key} only applies to [ram], not [{section}]"
                )));
            }
        }
        let ram_cfg = self.ram.as_ref();
        let ratio = ram_cfg
            .and_then(|r| r.reclaimable_as_free_ratio)
            .unwrap_or(DEFAULT_RECLAIMABLE_AS_FREE_RATIO);
        if !(0.0..=1.0).contains(&ratio) {
            return Err(ConfigError::InvalidRatio(
                "ram.reclaimable_as_free_ratio".into(),
                ratio,
            ));
        }
        let ram_accounting = RamAccounting {
            percent_base: ram_cfg.and_then(|r| r.percent_base).unwrap_or_default(),
            reclaimable_as_free_ratio: ratio,
        };
        let ram = memory_limits("ram", self.ram)?;
        let swap = memory_limits("swap", self.swap)?;
        let zram = memory_limits("zram", self.zram)?;
        for (section, limits) in [("swap", swap), ("zram", zram)] {
            let Some(limits) = limits else { continue };
            if limits.kill.is_some() && ram.is_none_or(|r| r.kill.is_none()) {
                return Err(ConfigError::RamGate(format!(
                    "[{section}] kill level needs a [ram] kill level: it only holds RAM kills back until {section} is exhausted too"
                )));
            }
            if limits.warn.is_some()
                && !limits.warn_independently
                && ram.is_none_or(|r| r.warn.is_none())
            {
                return Err(ConfigError::RamGate(format!(
                    "[{section}] warn level needs a [ram] warn level, or warn_independently = true"
                )));
            }
        }
        let psi = psi_limits(self.psi, self.check_interval_ms, total_ram)?;
        if psi.is_some() {
            psi_available().map_err(ConfigError::PsiUnavailable)?;
        }
        if ram.is_none() && swap.is_none() && zram.is_none() && psi.is_none() {
            return Err(ConfigError::EffectiveEmpty);
        }

        let pattern_err = |field: &'static str| {
            move |e: targeting::PatternError| ConfigError::Pattern {
                field,
                index: e.index,
                pattern: e.pattern,
                message: e.message,
            }
        };
        let targets = Targets {
            ignore: targeting::compile_patterns(&self.ignore_targets)
                .map_err(pattern_err("ignore_targets"))?,
            kill: targeting::compile_patterns(&self.kill_targets)
                .map_err(pattern_err("kill_targets"))?,
            allow_outside: self.allow_kill_outside_targets,
        };

        Ok(RuntimeContext {
            ram,
            swap,
            zram,
            psi,
            check_interval_ms: self.check_interval_ms,
            warn_reset_ms: self.warn_reset_ms,
            sigterm_wait_ms: self.sigterm_wait_ms,
            kill_strategy: self.kill_strategy,
            kill_until: self.kill_until,
            ram_accounting,
            targets,
        })
    }
}

/// Probes the real system: total RAM and PSI support.
pub fn build_for_this_system(config: Config) -> Result<RuntimeContext, ConfigError> {
    let total_ram = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| procfs::parse_meminfo(&t))
        .map(|m| m.total)
        .ok_or(ConfigError::MemInfoUnavailable)?;
    config.build(total_ram, || {
        let text = fs::read_to_string(PSI_PATH).map_err(|e| e.to_string())?;
        for line in ["some ", "full "] {
            if !text.lines().any(|l| l.starts_with(line)) {
                return Err(format!("no '{}' line", line.trim_end()));
            }
        }
        procfs::parse_psi_totals(&text)
            .map(|_| ())
            .ok_or_else(|| "unparsable total= value".to_string())
    })
}

fn check_range(field: &'static str, value: u64, (min, max): (u64, u64)) -> Result<(), ConfigError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::OutOfRange {
            field,
            value,
            min,
            max,
        })
    }
}

fn check_percent(
    section: &str,
    field: &str,
    value: Option<f32>,
) -> Result<Option<f32>, ConfigError> {
    match value {
        Some(p) if !(0.0..=100.0).contains(&p) => {
            Err(ConfigError::InvalidPercent(format!("{section}.{field}"), p))
        }
        other => Ok(other),
    }
}

fn memory_limits(
    section: &'static str,
    cfg: Option<MemoryConfig>,
) -> Result<Option<MemoryLimits>, ConfigError> {
    let Some(cfg) = cfg else { return Ok(None) };
    let warn_pct = check_percent(section, "warn_min_free_percent", cfg.warn_min_free_percent)?;
    let kill_pct = check_percent(section, "kill_min_free_percent", cfg.kill_min_free_percent)?;
    let pick = |bytes: Option<ByteSize>, pct: Option<f32>| match (bytes, pct) {
        (Some(b), _) => Some(Threshold::Bytes(b.0)),
        (None, Some(p)) => Some(Threshold::Percent(p)),
        (None, None) => None,
    };
    let limits = MemoryLimits {
        warn: pick(cfg.warn_min_free_bytes, warn_pct),
        kill: pick(cfg.kill_min_free_bytes, kill_pct),
        warn_independently: cfg.warn_independently.unwrap_or(false),
    };
    Ok((limits.warn.is_some() || limits.kill.is_some()).then_some(limits))
}

fn psi_limits(
    cfg: Option<PsiConfig>,
    global_interval: u64,
    total_ram: u64,
) -> Result<Option<PsiLimits>, ConfigError> {
    let Some(cfg) = cfg else { return Ok(None) };
    let psi_err = |msg: String| ConfigError::PsiConfig(msg);
    let warn_percent = check_percent("psi", "warn_max_percent", cfg.warn_max_percent)?;
    let kill_percent = check_percent("psi", "kill_max_percent", cfg.kill_max_percent)?;
    if warn_percent.is_none() && kill_percent.is_none() {
        return Ok(None);
    }

    let kill = match (kill_percent, cfg.amount_to_free) {
        (None, _) => None,
        (Some(_), None) => {
            return Err(psi_err(
                "kill_max_percent is set but amount_to_free is missing".into(),
            ));
        }
        (Some(_), Some(ByteSize(0))) => {
            return Err(psi_err("amount_to_free must be greater than 0".into()));
        }
        (Some(_), Some(ByteSize(amount))) if amount > total_ram / 2 => {
            return Err(psi_err(format!(
                "amount_to_free ({amount} bytes) exceeds 50% of total RAM ({total_ram} bytes)"
            )));
        }
        (Some(pct), Some(ByteSize(amount))) => Some((pct, amount)),
    };

    let check_interval_ms = cfg
        .check_interval_ms
        .unwrap_or_else(|| (global_interval * 10).min(INTERVAL_RANGE.1));
    check_range("psi.check_interval_ms", check_interval_ms, INTERVAL_RANGE)?;

    let warn_reset_percent = match (
        warn_percent,
        check_percent("psi", "warn_reset_percent", cfg.warn_reset_percent)?,
    ) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(psi_err(
                "warn_reset_percent is set but warn_max_percent is missing".into(),
            ));
        }
        (Some(warn), None) => Some(warn * 0.5),
        (Some(warn), Some(reset)) if reset >= warn => {
            return Err(psi_err(format!(
                "warn_reset_percent ({reset}) must be below warn_max_percent ({warn})"
            )));
        }
        (Some(_), Some(reset)) => Some(reset),
    };

    let warn_signal = cfg.warn_signal.unwrap_or_default();
    let kill_signal = cfg.kill_signal.unwrap_or_default();
    // Warn and kill levels are only comparable when they measure the same signal.
    let comparable_warn = warn_percent.filter(|_| warn_signal == kill_signal);

    let kill_reset_percent = match (
        kill_percent,
        check_percent("psi", "kill_reset_percent", cfg.kill_reset_percent)?,
    ) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(psi_err(
                "kill_reset_percent is set but kill_max_percent is missing".into(),
            ));
        }
        (Some(kill), reset) => {
            let reset = reset.unwrap_or_else(|| match comparable_warn {
                Some(warn) => (warn + kill) / 2.0,
                None => kill * 0.5,
            });
            if reset >= kill || comparable_warn.is_some_and(|warn| reset <= warn) {
                return Err(psi_err(format!(
                    "kill_reset_percent ({reset}) must be above warn_max_percent{} and below kill_max_percent ({kill})",
                    comparable_warn.map_or(String::new(), |w| format!(" ({w})"))
                )));
            }
            Some(reset)
        }
    };

    let kill_cooldown_ms = cfg.kill_cooldown_ms.unwrap_or(DEFAULT_PSI_COOLDOWN_MS);
    check_range("psi.kill_cooldown_ms", kill_cooldown_ms, PSI_COOLDOWN_RANGE)?;

    Ok(Some(PsiLimits {
        warn_percent,
        kill,
        check_interval_ms,
        warn_signal,
        kill_signal,
        warn_reset_percent,
        kill_reset_percent,
        kill_cooldown_ms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn build(toml_text: &str) -> Result<RuntimeContext, ConfigError> {
        let cfg: Config = toml::from_str(toml_text)
            .map_err(|e| ConfigError::FileParse(PathBuf::new(), e.to_string()))?;
        cfg.build(32 * GIB, || Ok(()))
    }

    #[test]
    fn defaults_build_and_round_trip_through_toml() {
        let text = toml::to_string(&Config::sane_defaults()).unwrap();
        let ctx = build(&text).unwrap();
        assert_eq!(ctx.metrics_enabled(), ["ram"]);
        assert_eq!(ctx.kill_until, KillUntil::KillThreshold);
    }

    #[test]
    fn bytes_override_percent() {
        let ctx = build("[ram]\nwarn_min_free_percent = 10.0\nwarn_min_free_bytes = \"2000MB\"\nkill_min_free_percent = 5.0\n").unwrap();
        let ram = ctx.ram.unwrap();
        assert_eq!(ram.warn, Some(Threshold::Bytes(2_000_000_000)));
        assert_eq!(ram.kill, Some(Threshold::Percent(5.0)));
    }

    #[test]
    fn sizes_print_back_exactly() {
        for raw in ["2000MB", "1.5GiB", "1"] {
            let size: ByteSize =
                toml::from_str::<PsiConfig>(&format!("amount_to_free = \"{raw}\""))
                    .unwrap()
                    .amount_to_free
                    .unwrap();
            let printed = toml::to_string(&PsiConfig {
                amount_to_free: Some(size),
                ..Default::default()
            })
            .unwrap();
            let reparsed: PsiConfig = toml::from_str(&printed).unwrap();
            assert_eq!(reparsed.amount_to_free, Some(size), "{raw} -> {printed}");
        }
    }

    #[test]
    fn empty_sections_disable_metrics() {
        assert!(matches!(
            build("[ram]\n[swap]\n"),
            Err(ConfigError::EffectiveEmpty)
        ));
        let ctx = build("[ram]\nkill_min_free_percent = 5.0\n[swap]\n[psi]\n").unwrap();
        assert_eq!(ctx.metrics_enabled(), ["ram"]);
    }

    #[test]
    fn swap_levels_need_the_ram_level_they_gate() {
        let gate_err = |text: &str| matches!(build(text), Err(ConfigError::RamGate(_)));
        assert!(gate_err(
            "[ram]\nwarn_min_free_percent = 10.0\n[zram]\nkill_min_free_percent = 5.0\n"
        ));
        assert!(gate_err(
            "[psi]\nwarn_max_percent = 40.0\n[swap]\nwarn_min_free_percent = 5.0\n"
        ));
        assert!(gate_err(
            "[ram]\nkill_min_free_percent = 5.0\nwarn_independently = true\n"
        ));
        // An independent warning stands alone.
        let ctx =
            build("[swap]\nwarn_min_free_percent = 5.0\nwarn_independently = true\n").unwrap();
        assert!(ctx.swap.unwrap().warn_independently);
        let ctx =
            build("[ram]\nkill_min_free_percent = 5.0\n[zram]\nkill_min_free_percent = 5.0\n")
                .unwrap();
        assert!(ctx.ram_kill_gated_without_psi_kill());
    }

    #[test]
    fn psi_kill_needs_a_sane_amount() {
        let base = "[psi]\nkill_max_percent = 80.0\n";
        assert!(matches!(build(base), Err(ConfigError::PsiConfig(_))));
        assert!(matches!(
            build(&format!("{base}amount_to_free = \"0\"\n")),
            Err(ConfigError::PsiConfig(_))
        ));
        assert!(matches!(
            build(&format!("{base}amount_to_free = \"20GiB\"\n")),
            Err(ConfigError::PsiConfig(_))
        ));
        let ctx = build(&format!("{base}amount_to_free = \"500MB\"\n")).unwrap();
        let psi = ctx.psi.unwrap();
        assert_eq!(psi.kill, Some((80.0, 500_000_000)));
        assert_eq!(psi.check_interval_ms, 10_000);
    }

    #[test]
    fn psi_reset_levels_default_and_are_validated() {
        let base =
            "[psi]\nwarn_max_percent = 40.0\nkill_max_percent = 80.0\namount_to_free = \"500MB\"\n";
        let psi = build(base).unwrap().psi.unwrap();
        assert_eq!(psi.warn_reset_percent, Some(20.0));
        assert_eq!(psi.kill_reset_percent, Some(60.0));
        assert_eq!(psi.kill_cooldown_ms, 30_000);

        let psi = build(&format!(
            "{base}warn_reset_percent = 35.0\nkill_reset_percent = 41.0\nkill_cooldown_ms = 0\n"
        ))
        .unwrap()
        .psi
        .unwrap();
        assert_eq!(
            (
                psi.warn_reset_percent,
                psi.kill_reset_percent,
                psi.kill_cooldown_ms
            ),
            (Some(35.0), Some(41.0), 0)
        );

        for bad in [
            "warn_reset_percent = 40.0",
            "kill_reset_percent = 40.0",
            "kill_reset_percent = 80.0",
        ] {
            assert!(
                matches!(
                    build(&format!("{base}{bad}\n")),
                    Err(ConfigError::PsiConfig(_))
                ),
                "{bad}"
            );
        }
        // Reset levels need the level they belong to.
        assert!(matches!(
            build("[psi]\nwarn_max_percent = 40.0\nkill_reset_percent = 50.0\n"),
            Err(ConfigError::PsiConfig(_))
        ));
        assert!(matches!(
            build(
                "[psi]\nkill_max_percent = 80.0\namount_to_free = \"500MB\"\nwarn_reset_percent = 10.0\n"
            ),
            Err(ConfigError::PsiConfig(_))
        ));
        // Different signals are not comparable: kill may sit below warn, and the default
        // kill reset level stops depending on warn.
        let split = "[psi]\nwarn_max_percent = 40.0\nkill_max_percent = 30.0\nkill_signal = \"full\"\namount_to_free = \"500MB\"\n";
        let psi = build(split).unwrap().psi.unwrap();
        assert_eq!(
            (psi.warn_signal, psi.kill_signal),
            (PsiSignal::Some, PsiSignal::Full)
        );
        assert_eq!(psi.kill_reset_percent, Some(15.0));
        assert_eq!(psi.warn_reset_percent, Some(20.0));
        assert!(matches!(
            build(&format!("{split}kill_reset_percent = 30.0\n")),
            Err(ConfigError::PsiConfig(_))
        ));
        assert!(matches!(
            build(&format!("{split}kill_reset_percent = 35.0\n")),
            Err(ConfigError::PsiConfig(_))
        ));
        let psi = build(&format!("{split}kill_reset_percent = 20.0\n"))
            .unwrap()
            .psi
            .unwrap();
        assert_eq!(psi.kill_reset_percent, Some(20.0));
        // Warn at or above kill leaves no room for a default kill reset level.
        assert!(matches!(
            build(
                "[psi]\nwarn_max_percent = 80.0\nkill_max_percent = 80.0\namount_to_free = \"500MB\"\n"
            ),
            Err(ConfigError::PsiConfig(_))
        ));
    }

    #[test]
    fn psi_unavailable_is_reported_only_when_configured() {
        let cfg: Config = toml::from_str("[psi]\nwarn_max_percent = 40.0\n").unwrap();
        assert!(matches!(
            cfg.build(GIB, || Err("nope".into())),
            Err(ConfigError::PsiUnavailable(_))
        ));
        let cfg: Config = toml::from_str("[ram]\nkill_min_free_percent = 5.0\n").unwrap();
        assert!(cfg.build(GIB, || Err("nope".into())).is_ok());
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        let ram = "[ram]\nkill_min_free_percent = 5.0\n";
        assert!(matches!(
            build(&format!("check_interval_ms = 50\n{ram}")),
            Err(ConfigError::OutOfRange {
                field: "check_interval_ms",
                ..
            })
        ));
        assert!(matches!(
            build(&format!("sigterm_wait_ms = 600000\n{ram}")),
            Err(ConfigError::OutOfRange {
                field: "sigterm_wait_ms",
                ..
            })
        ));
        assert!(matches!(
            build("[ram]\nkill_min_free_percent = 150.0\n"),
            Err(ConfigError::InvalidPercent(..))
        ));
        assert!(matches!(
            build("[ram]\nkill_min_free_percent = 5.0\nreclaimable_as_free_ratio = 1.5\n"),
            Err(ConfigError::InvalidRatio(..))
        ));
        assert!(matches!(
            build(&format!(
                "{ram}[zram]\nreclaimable_as_free_ratio = 0.5\nwarn_min_free_percent = 5.0\nwarn_independently = true\n"
            )),
            Err(ConfigError::RamGate(..))
        ));
    }

    #[test]
    fn typos_and_bad_sizes_fail_parsing() {
        assert!(matches!(
            build("[ram]\nkill_min_free_percnt = 5.0\n"),
            Err(ConfigError::FileParse(..))
        ));
        assert!(matches!(
            build("[ram]\nkill_min_free_bytes = \"lots\"\n"),
            Err(ConfigError::FileParse(..))
        ));
        assert!(matches!(
            build("kill_until = \"forever\"\n[ram]\nkill_min_free_percent = 5.0\n"),
            Err(ConfigError::FileParse(..))
        ));
    }

    #[test]
    fn bad_patterns_name_the_field() {
        let err = build("kill_targets = [\"ok\", \"/(/\"]\n[ram]\nkill_min_free_percent = 5.0\n")
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ConfigError::Pattern {
                field: "kill_targets",
                index: 1,
                ..
            }
        ));
    }
}
