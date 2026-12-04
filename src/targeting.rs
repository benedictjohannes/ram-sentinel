//! Which processes may be killed, and in what order. Pure logic over a [`ProcessView`];
//! reading `/proc` happens in the killer.

use regex::Regex;
use std::cmp::Ordering;

#[derive(Debug)]
pub enum Pattern {
    Substring(String),
    Regex(Regex),
    Prefix(String),
}

#[derive(Debug)]
pub struct TargetPattern {
    pub cgroup: Option<Pattern>,
    pub process: Pattern,
}

/// What we know about one process. `cgroup` is `None` when it wasn't read or couldn't be.
#[derive(Debug, Clone, Copy)]
pub struct ProcessView<'a> {
    pub name: &'a str,
    pub cmdline: &'a str,
    pub cgroup: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PatternError {
    pub index: usize,
    pub pattern: String,
    pub message: String,
}

impl Pattern {
    /// Prefix patterns match the start of the command line only; the others match the
    /// process name or the command line.
    fn matches_process(&self, view: &ProcessView) -> bool {
        match self {
            Pattern::Substring(s) => {
                view.name.contains(s.as_str()) || view.cmdline.contains(s.as_str())
            }
            Pattern::Regex(re) => re.is_match(view.name) || re.is_match(view.cmdline),
            Pattern::Prefix(p) => view.cmdline.starts_with(p.as_str()),
        }
    }

    fn matches_text(&self, text: &str) -> bool {
        match self {
            Pattern::Substring(s) => text.contains(s.as_str()),
            Pattern::Regex(re) => re.is_match(text),
            Pattern::Prefix(p) => text.starts_with(p.as_str()),
        }
    }
}

impl TargetPattern {
    pub fn matches(&self, view: &ProcessView) -> bool {
        if let Some(cgroup_pat) = &self.cgroup {
            match view.cgroup {
                Some(path) if cgroup_pat.matches_text(path) => {}
                _ => return false,
            }
        }
        self.process.matches_process(view)
    }
}

/// Parses `@[CGROUP]@ PROCESS`, `/regex/`, `^prefix` or a plain substring.
pub fn compile_patterns(raw: &[String]) -> Result<Vec<TargetPattern>, PatternError> {
    raw.iter()
        .enumerate()
        .map(|(index, s)| {
            let err = |message: String| PatternError {
                index,
                pattern: s.clone(),
                message,
            };
            if let Some(rest) = s.strip_prefix("@[") {
                let (cgroup, process) = rest
                    .split_once("]@ ")
                    .ok_or_else(|| err("missing closing ']@ ' after the cgroup pattern".into()))?;
                Ok(TargetPattern {
                    cgroup: Some(compile_single(cgroup).map_err(err)?),
                    process: compile_single(process).map_err(err)?,
                })
            } else {
                Ok(TargetPattern {
                    cgroup: None,
                    process: compile_single(s).map_err(err)?,
                })
            }
        })
        .collect()
}

fn compile_single(s: &str) -> Result<Pattern, String> {
    if s.is_empty() {
        return Err("empty pattern would match every process".into());
    }
    if s.len() > 2 && s.starts_with('/') && s.ends_with('/') {
        return Regex::new(&s[1..s.len() - 1])
            .map(Pattern::Regex)
            .map_err(|e| e.to_string());
    }
    if let Some(prefix) = s.strip_prefix('^').filter(|p| !p.is_empty()) {
        return Ok(Pattern::Prefix(prefix.to_owned()));
    }
    Ok(Pattern::Substring(s.to_owned()))
}

pub struct Targets {
    pub ignore: Vec<TargetPattern>,
    pub kill: Vec<TargetPattern>,
    pub allow_outside: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Eligibility {
    Ignored,
    /// Matches no kill target and killing outside targets is disallowed.
    NotTargeted,
    /// `match_index` is the first matching kill target, `None` for an allowed non-match.
    Candidate {
        match_index: Option<usize>,
    },
}

impl Targets {
    /// Whether classification needs the process's cgroup path.
    pub fn needs_cgroup(&self) -> bool {
        self.ignore
            .iter()
            .chain(&self.kill)
            .any(|p| p.cgroup.is_some())
    }

    pub fn classify(&self, view: &ProcessView) -> Eligibility {
        if self.ignore.iter().any(|p| p.matches(view)) {
            return Eligibility::Ignored;
        }
        match self.kill.iter().position(|p| p.matches(view)) {
            Some(i) => Eligibility::Candidate {
                match_index: Some(i),
            },
            None if self.kill.is_empty() || self.allow_outside => {
                Eligibility::Candidate { match_index: None }
            }
            None => Eligibility::NotTargeted,
        }
    }
}

/// Orders kill-target tiers: earlier targets first, non-matches last.
pub fn compare_tier(a: Option<usize>, b: Option<usize>) -> Ordering {
    a.unwrap_or(usize::MAX).cmp(&b.unwrap_or(usize::MAX))
}

/// Whether a candidate replaces the current champion: a better tier wins outright,
/// within a tier only a strictly higher score wins (first seen keeps ties).
pub fn beats(candidate: (Option<usize>, u64), champion: (Option<usize>, u64)) -> bool {
    match compare_tier(candidate.0, champion.0) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => candidate.1 > champion.1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(ignore: &[&str], kill: &[&str], allow_outside: bool) -> Targets {
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Targets {
            ignore: compile_patterns(&owned(ignore)).unwrap(),
            kill: compile_patterns(&owned(kill)).unwrap(),
            allow_outside,
        }
    }

    fn view<'a>(name: &'a str, cmdline: &'a str, cgroup: Option<&'a str>) -> ProcessView<'a> {
        ProcessView {
            name,
            cmdline,
            cgroup,
        }
    }

    const EDGE_TAB: &str = "/opt/microsoft/msedge/msedge --type=renderer --renderer-client-id=7";
    const EDGE_CG: &str =
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-microsoft\\x2dedge.scope";

    #[test]
    fn first_matching_kill_target_sets_tier() {
        let t = targets(
            &[],
            &["leaky-tab", "@[/edge/]@ type=renderer", "type=renderer"],
            false,
        );
        assert_eq!(
            t.classify(&view("msedge", EDGE_TAB, Some(EDGE_CG))),
            Eligibility::Candidate {
                match_index: Some(1)
            }
        );
        // Same process in a non-matching cgroup falls through to the unscoped rule.
        assert_eq!(
            t.classify(&view("msedge", EDGE_TAB, Some("/session.slice/x"))),
            Eligibility::Candidate {
                match_index: Some(2)
            }
        );
    }

    #[test]
    fn scoped_pattern_needs_a_known_cgroup() {
        let t = targets(&[], &["@[/edge/]@ type=renderer"], false);
        assert_eq!(
            t.classify(&view("msedge", EDGE_TAB, None)),
            Eligibility::NotTargeted
        );
    }

    #[test]
    fn ignore_wins_over_kill_targets() {
        let t = targets(&["@[session.slice]@ /./"], &["type=renderer"], false);
        assert_eq!(
            t.classify(&view(
                "x",
                "x --type=renderer",
                Some("/user.slice/session.slice/plasma.service")
            )),
            Eligibility::Ignored
        );
    }

    #[test]
    fn non_matches_follow_allow_outside_targets() {
        let strict = targets(&[], &["type=renderer"], false);
        let loose = targets(&[], &["type=renderer"], true);
        let editor = view("zed", "/usr/bin/zed", None);
        assert_eq!(strict.classify(&editor), Eligibility::NotTargeted);
        assert_eq!(
            loose.classify(&editor),
            Eligibility::Candidate { match_index: None }
        );
        // An empty kill list targets everything.
        assert_eq!(
            targets(&[], &[], false).classify(&editor),
            Eligibility::Candidate { match_index: None }
        );
    }

    #[test]
    fn substring_and_regex_match_name_prefix_matches_cmdline_only() {
        // Firefox tabs: comm is "Isolated Web Co", cmdline has -contentproc.
        let tab = view(
            "Isolated Web Co",
            "/usr/lib/firefox/firefox -contentproc -isForBrowser",
            None,
        );
        let t = targets(&[], &["Isolated Web", "/^Isolated/", "^Isolated"], false);
        assert!(t.kill[0].matches(&tab));
        assert!(t.kill[1].matches(&tab));
        assert!(!t.kill[2].matches(&tab));
        assert!(targets(&[], &["^/usr/lib/firefox"], false).kill[0].matches(&tab));
    }

    #[test]
    fn invalid_patterns_report_index() {
        let raw = vec!["ok".to_string(), "/(unclosed/".to_string()];
        assert_eq!(compile_patterns(&raw).unwrap_err().index, 1);
        let missing = vec!["@[/app.slice/ intellij".to_string()];
        assert!(compile_patterns(&missing).is_err());
        assert!(compile_patterns(&["".to_string()]).is_err());
    }

    #[test]
    fn tier_beats_score_and_ties_keep_first() {
        assert!(beats((Some(0), 1), (Some(1), 1_000)));
        assert!(!beats((None, 1_000), (Some(5), 1)));
        assert!(beats((Some(1), 11), (Some(1), 10)));
        assert!(!beats((Some(1), 10), (Some(1), 10)));
    }
}
