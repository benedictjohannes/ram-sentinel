mod config;
mod config_error;
mod events;
mod killer;
mod logging;
mod monitor;
mod policy;
mod procfs;
mod system;
mod targeting;

use clap::Parser;
use nix::sys::signal::{SigHandler, Signal, signal};
use std::fs;
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;
use std::time::Duration;

use crate::config::{Config, ConfigSource, PercentBase, RuntimeContext, Threshold};
use crate::events::{Bytes, Event, LogLevel, LogMode};
use crate::killer::Killer;
use crate::monitor::Monitor;
use crate::policy::{Metric, Verdict};

/// Pause after a kill sequence before checking again. `MemAvailable` lags behind process
/// exits because the kernel folds per-CPU memory counters about once a second; checking
/// sooner can see stale numbers and kill a victim that wasn't needed.
const SETTLE_MS: u64 = 1000;

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_shutdown_signal(_: i32) {
    RUNNING.store(false, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Optional Path to configuration file
    #[arg(long, short = 'c', value_name = "FILE")]
    config: Option<PathBuf>,

    /// Optional Log Format. Defaults to "compact".
    #[arg(long, value_name = "LOG_FORMAT", default_value = "compact")]
    log_format: LogMode,

    /// Optional Log Level. Defaults to "info".
    #[arg(long, value_name = "LOG_LEVEL", default_value = "info")]
    log_level: LogLevel,

    /// Run in "Dry Run" mode. Monitors memory but does not kill any processes.
    #[arg(long)]
    no_kill: bool,

    /// Optional Path to print configuration to. Defaults to stdout.
    #[arg(long, value_name = "FILE", num_args(0..=1), default_missing_value = "-")]
    print_config: Option<PathBuf>,

    /// Optional Path to print systemd user unit to. Defaults to stdout.
    #[arg(long, value_name = "FILE", num_args(0..=1), default_missing_value = "-")]
    print_systemd_user_unit: Option<PathBuf>,

    /// Check the configuration for errors and print the effective configuration.
    #[arg(long)]
    check_config: bool,
}

/// Writes `content` to the path, or stdout for "-", then exits.
fn output_and_exit(path: PathBuf, content: &str) -> ! {
    if path.as_os_str() == "-" {
        println!("{content}");
        exit(0);
    }
    match fs::write(&path, content) {
        Ok(()) => exit(0),
        Err(e) => {
            eprintln!("Error writing to file {path:?}: {e}");
            exit(1);
        }
    }
}

fn fail_config(e: config_error::ConfigError) -> ! {
    logging::log(LogLevel::Error, &format!("Configuration Error: {e}"));
    exit(e.exit_code());
}

fn main() {
    let args = Cli::parse();
    logging::init(args.log_level, args.log_format);

    if let Some(path) = args.print_systemd_user_unit {
        output_and_exit(path, &system::get_systemd_unit());
    }
    if let Some(path) = args.print_config {
        let text = toml::to_string(&Config::sane_defaults()).expect("default config serializes");
        output_and_exit(path, &text);
    }

    let (config, source) = Config::load(args.config).unwrap_or_else(|e| fail_config(e));

    if args.check_config {
        let text = toml::to_string(&config).expect("validated config serializes");
        let ctx = config::build_for_this_system(config).unwrap_or_else(|e| {
            eprintln!("Configuration Error: {e}");
            exit(e.exit_code());
        });
        println!("Configuration is valid:\n\n{text}");
        print_ram_levels(&ctx);
        for hint in oom_daemon_hints() {
            println!("\nNote: {hint}");
        }
        exit(0);
    }

    let ctx = config::build_for_this_system(config).unwrap_or_else(|e| fail_config(e));

    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        let handler = SigHandler::Handler(handle_shutdown_signal);
        for sig in [Signal::SIGTERM, Signal::SIGINT] {
            if let Err(e) = signal(sig, handler) {
                logging::log(
                    LogLevel::Error,
                    &format!("Failed to register {sig} handler: {e}"),
                );
            }
        }
    }

    if let Err(e) = logging::start_notifier() {
        logging::log(
            LogLevel::Error,
            &format!("Desktop notifications disabled: {e}"),
        );
    }
    // After the notifier thread exists, so its stack is counted now rather than mapped later.
    let locked_memory = lock_memory();

    match &source {
        ConfigSource::File(path) => logging::log(
            LogLevel::Info,
            &format!("Loaded configuration from {}", path.display()),
        ),
        ConfigSource::Defaults => logging::log(
            LogLevel::Info,
            "No configuration file found. Using sane defaults.",
        ),
    }
    run_loop(ctx, args.no_kill, locked_memory);
}

/// Keeps every page ram-sentinel touches resident, so it isn't swapped out exactly when it
/// has to act. `MCL_ONFAULT` locks pages as they are used instead of whole reservations
/// (thread stacks, allocator arenas), keeping the locked amount to what's actually used.
fn lock_memory() -> bool {
    // SAFETY: mlockall has no memory arguments.
    let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if rc == 0 {
        return true;
    }
    let e = std::io::Error::last_os_error();
    logging::log(
        LogLevel::Info,
        &format!(
            "Memory not locked ({e}); ram-sentinel may be swapped out under pressure. Raise the memlock limit (e.g. LimitMEMLOCK=64M in the service) to enable it."
        ),
    );
    false
}

fn self_rss_bytes() -> u64 {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
    fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| procfs::parse_statm(&s))
        .map_or(0, |m| m.resident * page)
}

/// What the RAM levels mean on this system right now: a percentage moves with the base.
fn print_ram_levels(ctx: &RuntimeContext) {
    let Some(limits) = ctx.ram else { return };
    let Some(m) = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| procfs::parse_meminfo(&t))
    else {
        return;
    };
    let acc = ctx.ram_accounting;
    let usage = policy::ram_usage(m, acc);
    let base = match acc.percent_base {
        PercentBase::UserMem => {
            "user_mem (MemAvailable + AnonPages; shrinks as kernel memory such as the zram pool grows)"
        }
        PercentBase::MemTotal => "mem_total (MemTotal)",
    };
    println!(
        "RAM now: MemAvailable {}, MemTotal {}. Percent base: {base} = {}",
        Bytes(m.available),
        Bytes(m.total),
        Bytes(usage.total)
    );
    println!(
        "Counted as free: {} (MemAvailable, with {} of KReclaimable {} counted)",
        Bytes(usage.free),
        acc.reclaimable_as_free_ratio,
        Bytes(m.kreclaimable)
    );
    for (name, level) in [("warn", limits.warn), ("kill", limits.kill)] {
        match level {
            Some(t @ Threshold::Percent(p)) => println!(
                "  {name}: {p}% of the base = {} now",
                Bytes(t.to_bytes(usage.total))
            ),
            Some(Threshold::Bytes(b)) => println!("  {name}: {} (fixed)", Bytes(b)),
            None => {}
        }
    }
}

/// Another OOM daemon racing ram-sentinel decides who dies first, so say so.
fn oom_daemon_hints() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())))
        .filter_map(|e| {
            let comm = fs::read_to_string(e.path().join("comm")).ok()?;
            let name = ["earlyoom", "systemd-oomd"]
                .into_iter()
                .find(|d| comm.trim_end() == *d)?;
            Some(format!(
                "{name} is running (PID {}). It acts on its own thresholds, so whichever daemon crosses its level first picks the victim; stop one of them to keep ram-sentinel's kill_targets in charge.",
                e.file_name().to_string_lossy()
            ))
        })
        .collect()
}

fn run_loop(ctx: RuntimeContext, no_kill: bool, locked_memory: bool) {
    let mut monitor = Monitor::new(&ctx);
    let mut killer = Killer::new();

    let metrics = ctx.metrics_enabled();
    logging::emit(&Event::Startup {
        version: env!("CARGO_PKG_VERSION"),
        pid: std::process::id(),
        metrics_enabled: &metrics,
        check_interval_ms: ctx.check_interval_ms,
        psi_interval_ms: ctx.psi.map(|p| p.check_interval_ms),
        locked_memory,
        rss_bytes: self_rss_bytes(),
    });
    if ctx.ram_kill_gated_without_psi_kill() {
        logging::log(
            LogLevel::Info,
            "RAM kills wait for swap/zram to be exhausted too, but [psi] has no kill level: if RAM runs out before swap fills (badly compressible zram, large disk swap), only the kernel OOM killer will act.",
        );
    }
    for hint in oom_daemon_hints() {
        logging::log(LogLevel::Info, &hint);
    }

    while RUNNING.load(Ordering::SeqCst) {
        let snapshot = monitor.sample(&ctx);
        let mut pause_ms = ctx.check_interval_ms;

        match policy::evaluate(&ctx, &snapshot) {
            Verdict::Normal => {}
            Verdict::Warn(w) => {
                let b = w.breach;
                if monitor.try_warn(&ctx, b.metric) {
                    if b.metric == Metric::Psi {
                        monitor.latch_psi_warn();
                    }
                    logging::emit(&Event::Warn {
                        metric: b.metric,
                        observed: b.observed,
                        threshold: b.threshold,
                        unit: b.unit,
                        psi_signal: b.signal,
                        context: &w.context,
                    });
                }
            }
            Verdict::Kill {
                breach,
                target_free_bytes,
            } if no_kill => {
                // Nothing changes without a kill, so debounce like a warning.
                if monitor.try_warn(&ctx, breach.metric) {
                    killer.dry_run(&breach, target_free_bytes);
                }
            }
            Verdict::Kill {
                breach,
                target_free_bytes,
            } => {
                killer.run(&ctx, &breach, target_free_bytes);
                if breach.metric == Metric::Psi {
                    monitor.latch_psi_kill();
                }
                monitor.reset_psi_baseline();
                pause_ms = pause_ms.max(SETTLE_MS);
            }
        }
        sleep(Duration::from_millis(pause_ms));
    }

    logging::log(LogLevel::Info, "Exiting ram-sentinel.");
}
