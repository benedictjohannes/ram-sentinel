//! Emits events to stdout (compact or JSON lines) and, off the main thread, to desktop notifications.

use crate::events::{Event, LogLevel, LogMode};
use chrono::{SecondsFormat, Utc};
use notify_rust::Notification;
use serde::Serialize;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{LazyLock, OnceLock};
use std::thread;
use std::time::Instant;

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);
static MODE: AtomicU8 = AtomicU8::new(LogMode::Compact as u8);
static START: LazyLock<Instant> = LazyLock::new(Instant::now);
static NOTIFIER: OnceLock<SyncSender<Note>> = OnceLock::new();

/// Pending notifications beyond this are dropped rather than queued.
const NOTIFY_QUEUE: usize = 8;

struct Note {
    summary: &'static str,
    body: String,
    icon: &'static str,
}

pub fn init(level: LogLevel, mode: LogMode) {
    LEVEL.store(level as u8, Ordering::Relaxed);
    MODE.store(mode as u8, Ordering::Relaxed);
    LazyLock::force(&START);
}

pub fn level() -> LogLevel {
    LogLevel::from_u8(LEVEL.load(Ordering::Relaxed))
}

/// Starts the notification worker. D-Bus calls block until the notification server answers,
/// which can take seconds when the desktop itself is starved of memory; the worker keeps that
/// away from monitoring and killing.
pub fn start_notifier() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel::<Note>(NOTIFY_QUEUE);
    thread::Builder::new()
        .name("notifier".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            for note in rx {
                // Fails when no notification daemon is running; logs already have the event.
                let _ = Notification::new()
                    .appname("ram-sentinel")
                    .summary(note.summary)
                    .body(&note.body)
                    .icon(note.icon)
                    .show();
            }
        })?;
    let _ = NOTIFIER.set(tx);
    Ok(())
}

pub fn emit(event: &Event<'_>) {
    if let (Some(tx), Some((summary, icon))) = (NOTIFIER.get(), event.notification()) {
        let _ = tx.try_send(Note {
            summary,
            body: event.to_string(),
            icon,
        });
    }

    let severity = event.severity();
    if severity > level() {
        return;
    }
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut out = io::stdout().lock();
    // Write errors (closed stdout, full pipe) must never take the daemon down.
    let _ = if MODE.load(Ordering::Relaxed) == LogMode::Json as u8 {
        let line = Envelope {
            ts: &ts,
            mono_ms: START.elapsed().as_millis() as u64,
            level: severity.as_str(),
            event,
        };
        serde_json::to_writer(&mut out, &line)
            .map_err(io::Error::from)
            .and_then(|_| out.write_all(b"\n"))
    } else {
        writeln!(out, "{ts} [{}] {event}", severity.as_str())
    };
    let _ = out.flush();
}

pub fn log(level: LogLevel, text: &str) {
    emit(&Event::Log { level, text });
}

#[derive(Serialize)]
struct Envelope<'a> {
    ts: &'a str,
    mono_ms: u64,
    level: &'static str,
    #[serde(flatten)]
    event: &'a Event<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Breach, Metric, PsiSignal, Unit};

    fn json(event: &Event) -> serde_json::Value {
        let line = Envelope {
            ts: "t",
            mono_ms: 7,
            level: event.severity().as_str(),
            event,
        };
        serde_json::to_value(&line).unwrap()
    }

    #[test]
    fn json_lines_carry_envelope_and_tag() {
        let v = json(&Event::Log {
            level: LogLevel::Warn,
            text: "hello",
        });
        assert_eq!(
            v,
            serde_json::json!({"ts": "t", "mono_ms": 7, "level": "WARN", "event": "log", "text": "hello"})
        );
    }

    #[test]
    fn unmatched_candidates_serialize_null_tier() {
        let v = json(&Event::KillCandidate {
            seq: 1,
            pid: 2,
            name: "x",
            match_index: None,
            score: 0,
            rss_bytes: 0,
            expected_free_bytes: 0,
        });
        assert_eq!(v["match_index"], serde_json::Value::Null);
        assert_eq!(v["event"], "kill_candidate");
    }

    #[test]
    fn psi_text_uses_greater_than() {
        let e = Event::Warn {
            metric: Metric::Psi,
            observed: 92.0,
            threshold: 85.0,
            unit: Unit::Percent,
            psi_signal: Some(PsiSignal::Some),
            context: &[],
        };
        assert_eq!(e.to_string(), "Memory pressure 92.00% > limit 85.00%");
        assert_eq!(json(&e)["metric"], "psi");
        assert_eq!(json(&e)["psi_signal"], "some");
        assert_eq!(json(&e)["context"], serde_json::json!([]));
    }

    #[test]
    fn ram_warning_carries_swap_context() {
        let zram = Breach {
            metric: Metric::Zram,
            observed: 0.5,
            threshold: 5.0,
            unit: Unit::Percent,
            signal: None,
        };
        let e = Event::Warn {
            metric: Metric::Ram,
            observed: 2_950_000_000.0,
            threshold: 3_000_000_000.0,
            unit: Unit::Bytes,
            psi_signal: None,
            context: &[None, Some(zram)],
        };
        assert_eq!(
            e.to_string(),
            "RAM free 2.95 GB < limit 3.00 GB; ZRAM free 0.50% < limit 5.00%"
        );
        assert_eq!(
            json(&e)["context"],
            serde_json::json!([{"metric": "zram", "observed": 0.5, "threshold": 5.0, "unit": "percent"}])
        );
    }
}
