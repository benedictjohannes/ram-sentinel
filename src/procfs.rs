//! `/proc` access, split in two layers:
//! - pure `parse_*` functions turning kernel text into values (unit-tested with real kernel output);
//! - [`ProcReader`], a reusable fixed buffer so steady-state reads never grow memory.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};

/// Bytes of memory from `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    /// Anonymous pages resident in RAM (swapped-out ones excluded).
    pub anon_pages: u64,
    /// Kernel memory the kernel considers reclaimable (mostly slab caches); `MemAvailable`
    /// counts nearly all of it as free.
    pub kreclaimable: u64,
}

/// Parses `MemTotal`, `MemAvailable`, `AnonPages` and `KReclaimable` (kernel reports KiB despite
/// the "kB" label).
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let mut fields = [None; 4];
    let mut found = 0;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let i = match key {
            "MemTotal" => 0,
            "MemAvailable" => 1,
            "AnonPages" => 2,
            "KReclaimable" => 3,
            _ => continue,
        };
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        if fields[i].replace(kib.saturating_mul(1024)).is_none() {
            found += 1;
            if found == fields.len() {
                break;
            }
        }
    }
    let [total, available, anon_pages, kreclaimable] = fields;
    Some(MemInfo {
        total: total?,
        available: available?,
        anon_pages: anon_pages?,
        // Added in 4.20; without it, nothing is discounted.
        kreclaimable: kreclaimable.unwrap_or(0),
    })
}

/// Swap capacity split into disk-backed swap and zram, in bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SwapTotals {
    pub disk_total: u64,
    pub disk_free: u64,
    pub zram_total: u64,
    pub zram_free: u64,
}

/// Parses `/proc/swaps`. Returns `None` when the header does not have the expected
/// `Filename Type Size Used ...` layout, so a format change can't be misread silently.
pub fn parse_swaps(text: &str) -> Option<SwapTotals> {
    let mut lines = text.lines();
    let mut header = lines.next()?.split_whitespace();
    if header.next() != Some("Filename") {
        return None;
    }
    if header.nth(1) != Some("Size") || header.next() != Some("Used") {
        return None;
    }

    let mut totals = SwapTotals::default();
    for line in lines {
        let mut cols = line.split_whitespace();
        let (Some(name), Some(_kind), Some(size), Some(used)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let (Ok(size_kib), Ok(used_kib)) = (size.parse::<u64>(), used.parse::<u64>()) else {
            continue;
        };
        let total = size_kib.saturating_mul(1024);
        let free = total.saturating_sub(used_kib.saturating_mul(1024));
        if name.starts_with("/dev/zram") {
            totals.zram_total += total;
            totals.zram_free += free;
        } else {
            totals.disk_total += total;
            totals.disk_free += free;
        }
    }
    Some(totals)
}

/// Cumulative stall times (microseconds) from `/proc/pressure/memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsiTotals {
    /// At least one task was stalled.
    pub some: u64,
    /// All non-idle tasks were stalled at once.
    pub full: u64,
}

pub fn parse_psi_totals(text: &str) -> Option<PsiTotals> {
    let total = |prefix: &str| -> Option<u64> {
        text.lines()
            .find(|l| l.starts_with(prefix))?
            .split_whitespace()
            .find_map(|part| part.strip_prefix("total="))?
            .parse()
            .ok()
    };
    Some(PsiTotals {
        some: total("some ")?,
        full: total("full ")?,
    })
}

/// Parses `starttime` (field 22, clock ticks since boot) from `/proc/<pid>/stat`.
/// The comm field may contain spaces and `)`, so fields are counted after the *last* `)`.
pub fn parse_stat_start_time(text: &str) -> Option<u64> {
    let (_, after_comm) = text.rsplit_once(')')?;
    // after_comm starts at field 3 (state), so field 22 is index 19.
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

/// Page counts from `/proc/<pid>/statm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statm {
    pub resident: u64,
    /// Resident pages backed by files or shared memory; not freed by killing this process alone.
    pub shared: u64,
}

pub fn parse_statm(text: &str) -> Option<Statm> {
    let mut cols = text.split_whitespace();
    let _size = cols.next()?;
    let resident = cols.next()?.parse().ok()?;
    let shared = cols.next()?.parse().ok()?;
    Some(Statm { resident, shared })
}

/// Returns the cgroup v2 path (the `0::` line) from `/proc/<pid>/cgroup`.
pub fn parse_cgroup_v2_path(text: &str) -> Option<&str> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    Some(if path.is_empty() { "/" } else { path })
}

pub fn parse_oom_score(text: &str) -> Option<u64> {
    // oom_score is 0..=2000 on current kernels; clamp anything negative from older ones.
    let v: i64 = text.trim().parse().ok()?;
    Some(v.max(0) as u64)
}

/// Turns raw `/proc/<pid>/cmdline` bytes (NUL-separated argv) into a space-separated string
/// in place. Returns the meaningful length (trailing separators trimmed).
pub fn normalize_cmdline(raw: &mut [u8]) -> usize {
    for b in raw.iter_mut() {
        if *b == 0 {
            *b = b' ';
        }
    }
    raw.iter().rposition(|b| *b != b' ').map_or(0, |i| i + 1)
}

/// Longest valid UTF-8 prefix. `/proc` text is ASCII in practice; cmdlines may not be.
pub fn utf8_prefix(bytes: &[u8]) -> &str {
    match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
    }
}

/// Reads `/proc` files into a buffer allocated once. Content longer than the buffer is
/// truncated, which is fine for every file we read (cmdline matching only needs a prefix).
pub struct ProcReader {
    buf: Vec<u8>,
    path: String,
}

impl ProcReader {
    pub fn new(capacity: usize) -> Self {
        Self {
            // Zero-filled so the pages are touched (and locked by mlockall) up front.
            buf: vec![0; capacity],
            path: String::with_capacity(64),
        }
    }

    /// Reads `/proc/<pid>/<file>`, returning the raw bytes.
    pub fn read_pid_bytes(&mut self, pid: u32, file: &str) -> io::Result<&mut [u8]> {
        self.path.clear();
        let _ = write!(self.path, "/proc/{pid}/{file}");
        let n = read_into(&self.path, &mut self.buf)?;
        Ok(&mut self.buf[..n])
    }

    pub fn read_pid(&mut self, pid: u32, file: &str) -> io::Result<&str> {
        let bytes = self.read_pid_bytes(pid, file)?;
        Ok(utf8_prefix(bytes))
    }

    pub fn read(&mut self, path: &str) -> io::Result<&str> {
        let n = read_into(path, &mut self.buf)?;
        Ok(utf8_prefix(&self.buf[..n]))
    }
}

fn read_into(path: &str, buf: &mut [u8]) -> io::Result<usize> {
    let mut file = File::open(path)?;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:       31940392 kB\nMemFree:         5241268 kB\nMemAvailable:    8496172 kB\nBuffers:              24 kB\nCached:          3082136 kB\nSwapCached:        11044 kB\nActive:          3948476 kB\nInactive:        7195836 kB\nActive(anon):    3800932 kB\nInactive(anon):  4556868 kB\nSwapTotal:      31939580 kB\nSwapFree:          18316 kB\nDirty:              4788 kB\nAnonPages:       8065940 kB\nMapped:           939048 kB\nShmem:            290232 kB\nKReclaimable:     932440 kB\nSlab:            1651008 kB\nSReclaimable:     932440 kB\nSUnreclaim:       718568 kB\n";

    #[test]
    fn meminfo_converts_kib_to_bytes() {
        assert_eq!(
            parse_meminfo(MEMINFO),
            Some(MemInfo {
                total: 31_940_392 * 1024,
                available: 8_496_172 * 1024,
                anon_pages: 8_065_940 * 1024,
                kreclaimable: 932_440 * 1024,
            })
        );
    }

    #[test]
    fn meminfo_missing_a_field_is_rejected() {
        assert_eq!(
            parse_meminfo("MemTotal: 100 kB\nMemAvailable: 50 kB\n"),
            None
        );
        // Pre-4.20 kernels have no KReclaimable: still readable, nothing to discount.
        let old = MEMINFO.replace("KReclaimable:     932440 kB\n", "");
        assert_eq!(parse_meminfo(&old).map(|m| m.kreclaimable), Some(0));
    }

    #[test]
    fn swaps_splits_zram_from_disk() {
        let text = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
/dev/zram0                              partition\t31939580\t27922400\t100\n\
/swapfile                               file\t\t8388604\t\t1024\t\t-2\n";
        let t = parse_swaps(text).unwrap();
        assert_eq!(t.zram_total, 31_939_580 * 1024);
        assert_eq!(t.zram_free, (31_939_580 - 27_922_400) * 1024);
        assert_eq!(t.disk_total, 8_388_604 * 1024);
        assert_eq!(t.disk_free, (8_388_604 - 1024) * 1024);
    }

    #[test]
    fn swaps_with_no_devices_is_zero_not_error() {
        let t = parse_swaps("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n").unwrap();
        assert_eq!(t, SwapTotals::default());
    }

    #[test]
    fn swaps_with_unknown_layout_is_rejected() {
        assert_eq!(parse_swaps("Filename Type Used Size Priority\n"), None);
        assert_eq!(parse_swaps(""), None);
    }

    #[test]
    fn psi_reads_some_and_full() {
        let text = "some avg10=0.00 avg60=0.00 avg300=0.06 total=1206246140\nfull avg10=0.00 avg60=0.00 avg300=0.03 total=1128843592\n";
        assert_eq!(
            parse_psi_totals(text),
            Some(PsiTotals {
                some: 1_206_246_140,
                full: 1_128_843_592
            })
        );
        assert_eq!(parse_psi_totals("some avg10=0.00 total=1\n"), None);
    }

    #[test]
    fn stat_start_time_survives_hostile_comm() {
        let real = "3064500 (omp) S 2339035 3064500 3064500 0 -1 4194304 186115 1731566 275 290 1744 157 10451 1020 36 16 81 0 67159334 8096141312 78795";
        assert_eq!(parse_stat_start_time(real), Some(67_159_334));
        let hostile = "42 (a) b) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0";
        assert_eq!(parse_stat_start_time(hostile), Some(999));
    }

    #[test]
    fn statm_reads_resident_and_shared() {
        assert_eq!(
            parse_statm("1976597 78829 34654 19978 0 1674128 0\n"),
            Some(Statm {
                resident: 78_829,
                shared: 34_654
            })
        );
    }

    #[test]
    fn cgroup_v2_path_ignores_v1_lines_and_normalizes_root() {
        let hybrid = "12:memory:/foo\n0::/user.slice/user-1000.slice/app.slice/x.service\n";
        assert_eq!(
            parse_cgroup_v2_path(hybrid),
            Some("/user.slice/user-1000.slice/app.slice/x.service")
        );
        assert_eq!(parse_cgroup_v2_path("0::\n"), Some("/"));
        assert_eq!(parse_cgroup_v2_path("1:name=systemd:/\n"), None);
    }

    #[test]
    fn cmdline_nuls_become_spaces_and_trailing_is_trimmed() {
        let mut raw = *b"/usr/bin/foo\0--type=renderer\0";
        let n = normalize_cmdline(&mut raw);
        assert_eq!(&raw[..n], b"/usr/bin/foo --type=renderer");
        assert_eq!(normalize_cmdline(&mut []), 0);
    }

    #[test]
    fn invalid_utf8_keeps_valid_prefix() {
        assert_eq!(utf8_prefix(b"abc\xffdef"), "abc");
    }

    #[test]
    fn reader_reads_own_process() {
        let mut r = ProcReader::new(4096);
        let pid = std::process::id();
        let stat = r.read_pid(pid, "stat").unwrap().to_owned();
        assert!(parse_stat_start_time(&stat).is_some());
        assert!(parse_meminfo(r.read("/proc/meminfo").unwrap()).is_some());
    }
}
