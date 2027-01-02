//! Shared Docker Engine API filter matching, timestamp/duration parsing, signal parsing,
//! Healthcheck state machine, and RestartPolicy helpers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use oskit_client::{Health, HealthcheckResult, RestartPolicy};
use regex_lite::Regex;

/// Maximum number of probe results retained in `ContainerState.Health.Log` (matches Docker).
pub const MAX_HEALTH_LOG_ENTRIES: usize = 5;
/// Maximum bytes of probe stdout+stderr retained per `HealthcheckResult.Output`.
pub const MAX_HEALTH_OUTPUT_BYTES: usize = 4096;

/// Parses a Docker timestamp query parameter (`since` / `until`) into Unix seconds.
///
/// Accepts:
/// - Unix integer seconds (`1700000000`) or fractional seconds (`1700000000.5`)
/// - RFC3339 timestamps (`2027-01-01T12:00:00Z`, `2027-01-01T12:00:00.123456789Z`, `+08:00`, `-05:00`)
/// - Go-style relative durations (`30s`, `5m`, `1h`, `1h30m`, `2d`) interpreted as `now_secs - duration`.
pub fn parse_docker_timestamp_secs(raw: &str, now_secs: i64) -> Option<i64> {
    parse_docker_timestamp_millis(raw, now_secs.saturating_mul(1000)).map(|ms| ms.div_euclid(1000))
}

/// Parses a Docker timestamp query parameter (`since` / `until`) into Unix milliseconds.
pub fn parse_docker_timestamp_millis(raw: &str, now_ms: i64) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // 1. Plain Unix integer seconds
    if let Ok(sec) = s.parse::<i64>() {
        return Some(sec.saturating_mul(1000));
    }

    // 2. Fractional Unix seconds (e.g. `1700000000.250`)
    if !s.contains('T')
        && !s.contains('t')
        && !s.contains('-')
        && let Some((sec_part, frac_part)) = s.split_once('.')
        && let Ok(sec) = sec_part.parse::<i64>()
        && !frac_part.is_empty()
        && frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        let ms = parse_frac_millis(frac_part);
        return Some(sec.saturating_mul(1000).saturating_add(ms));
    }

    // 3. RFC3339 timestamp
    if let Some(ms) = parse_rfc3339_to_unix_millis(s) {
        return Some(ms);
    }

    // 4. Go-style relative duration (`5m`, `1h30m`, `500ms`, `2d`) -> relative to `now_ms`.
    if let Some(dur) = parse_go_duration(s) {
        let dur_ms = dur.as_millis().min(i64::MAX as u128) as i64;
        return Some(now_ms.saturating_sub(dur_ms));
    }

    None
}

/// Parses an RFC3339 timestamp string into Unix seconds.
pub fn parse_rfc3339_to_unix_secs(s: &str) -> Option<i64> {
    parse_rfc3339_to_unix_millis(s).map(|ms| ms.div_euclid(1000))
}

/// Parses an RFC3339 timestamp string (`YYYY-MM-DD[T| ]HH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`) into Unix ms.
pub fn parse_rfc3339_to_unix_millis(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let time_part = &s[11..];
    if time_part.len() < 8 || time_part.as_bytes()[2] != b':' || time_part.as_bytes()[5] != b':' {
        return None;
    }
    let hour: u32 = time_part[0..2].parse().ok()?;
    let min: u32 = time_part[3..5].parse().ok()?;
    let sec: u32 = time_part[6..8].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &time_part[8..];
    let mut frac_ms: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digit_len == 0 {
            return None;
        }
        frac_ms = parse_frac_millis(&after_dot[..digit_len]);
        rest = &after_dot[digit_len..];
    }

    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() == 6 {
        let sign = if rest.starts_with('-') { -1i64 } else { 1i64 };
        if rest.as_bytes()[3] != b':' {
            return None;
        }
        let tzh: i64 = rest[1..3].parse().ok()?;
        let tzm: i64 = rest[4..6].parse().ok()?;
        if tzh > 23 || tzm > 59 {
            return None;
        }
        sign * (tzh * 3600 + tzm * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))?
        .checked_sub(tz_offset_secs)?;
    Some(secs.saturating_mul(1000).saturating_add(frac_ms))
}

fn parse_frac_millis(frac_digits: &str) -> i64 {
    let mut padded = [b'0'; 3];
    for (i, b) in frac_digits.bytes().take(3).enumerate() {
        padded[i] = b;
    }
    std::str::from_utf8(&padded)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

/// Howard Hinnant's inverse Gregorian civil date algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parses Go-style duration strings such as `30s`, `5m`, `1h30m`, `500ms`, `2d`.
pub fn parse_go_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total_nanos: u128 = 0;
    let mut any_unit = false;

    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == num_start {
            return None;
        }
        let int_part: u128 = s[num_start..idx].parse().ok()?;
        let mut frac_part: u128 = 0;
        let mut frac_scale: u128 = 1;
        if idx < bytes.len() && bytes[idx] == b'.' {
            idx += 1;
            let frac_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                if frac_scale < 1_000_000_000 {
                    frac_part = frac_part * 10 + (bytes[idx] - b'0') as u128;
                    frac_scale *= 10;
                }
                idx += 1;
            }
            if idx == frac_start {
                return None;
            }
        }
        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() && bytes[idx] != b'.' {
            idx += 1;
        }
        if idx == unit_start {
            return None;
        }
        let unit_nanos: u128 = match &s[unit_start..idx] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            "d" => 86_400 * 1_000_000_000,
            _ => return None,
        };
        total_nanos = total_nanos
            .checked_add(int_part.checked_mul(unit_nanos)?)?
            .checked_add((frac_part.checked_mul(unit_nanos)?) / frac_scale)?;
        any_unit = true;
    }

    if !any_unit {
        return None;
    }
    let secs = (total_nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, nanos))
}

// ---------------------------------------------------------------------------
// Generic Docker JSON Filter Helpers
// ---------------------------------------------------------------------------

/// Evaluates positive `label` filter expressions (all expressions are ANDed).
pub fn matches_label_filters(
    labels: Option<&HashMap<String, String>>,
    exprs: &[String],
) -> bool {
    exprs.iter().all(|expr| match expr.split_once('=') {
        Some((lk, lv)) => labels
            .and_then(|m| m.get(lk))
            .is_some_and(|actual| actual == lv),
        None => labels.is_some_and(|m| m.contains_key(expr)),
    })
}

/// Evaluates negative `label!` filter expressions (must NOT match any expression).
pub fn matches_negated_label_filters(
    labels: Option<&HashMap<String, String>>,
    exprs: &[String],
) -> bool {
    exprs.iter().all(|expr| match expr.split_once('=') {
        Some((lk, lv)) => !labels
            .and_then(|m| m.get(lk))
            .is_some_and(|actual| actual == lv),
        None => !labels.is_some_and(|m| m.contains_key(expr)),
    })
}

/// Parses a Docker boolean filter value (`["true"]`, `["1"]`, `["false"]`, `["0"]`).
pub fn parse_bool_filter(vals: &[String]) -> Option<bool> {
    let last = vals.last()?.trim().to_ascii_lowercase();
    match last.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// Pre-compiled Docker regex or literal substring filter matcher.
#[derive(Debug, Clone)]
pub enum CompiledPattern {
    Regex(Regex),
    Literal(String),
}

impl CompiledPattern {
    /// Compiles `pattern` once as a regex, falling back to literal substring matching if invalid.
    pub fn compile(pattern: &str) -> Self {
        match Regex::new(pattern) {
            Ok(re) => Self::Regex(re),
            Err(_) => Self::Literal(pattern.to_string()),
        }
    }

    /// Evaluates the pre-compiled pattern against `haystack`.
    pub fn is_match(&self, haystack: &str) -> bool {
        match self {
            Self::Regex(re) => re.is_match(haystack),
            Self::Literal(lit) => haystack.contains(lit.as_str()),
        }
    }

    /// Evaluates Docker container name filter semantics against a normalized name (matching
    /// either `name` or `/{name}` without allocating unless needed).
    pub fn is_match_container_name(&self, clean_name: &str) -> bool {
        match self {
            Self::Regex(re) => {
                if re.is_match(clean_name) {
                    return true;
                }
                let mut with_slash = String::with_capacity(clean_name.len() + 1);
                with_slash.push('/');
                with_slash.push_str(clean_name);
                re.is_match(&with_slash)
            }
            Self::Literal(lit) => {
                let clean = lit.trim_start_matches('/');
                clean_name.contains(clean)
            }
        }
    }
}

const MAX_CACHED_PATTERNS: usize = 128;

thread_local! {
    static PATTERN_CACHE: RefCell<HashMap<String, CompiledPattern>> = RefCell::new(HashMap::new());
}

/// Matches `haystack` against a Docker regex or substring pattern using a bounded
/// thread-local pre-compiled regex cache to avoid recompiling inside loops.
pub fn matches_pattern(haystack: &str, pattern: &str) -> bool {
    PATTERN_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(compiled) = map.get(pattern) {
            return compiled.is_match(haystack);
        }
        let compiled = CompiledPattern::compile(pattern);
        let matched = compiled.is_match(haystack);
        if map.len() >= MAX_CACHED_PATTERNS {
            map.clear();
        }
        map.insert(pattern.to_string(), compiled);
        matched
    })
}

/// Matches an image's tags or ID against a Docker `reference` filter (supporting `*` wildcards).
pub fn matches_image_reference(repo_tags: &[String], image_id: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return true;
    }
    if image_id == pat || image_id.strip_prefix("sha256:").is_some_and(|h| h.starts_with(pat)) {
        return true;
    }

    let (pat_repo, pat_tag) = split_ref_pattern(pat);
    for tag in repo_tags {
        if tag == "<none>:<none>" {
            continue;
        }
        // Check against full canonical tag and short Docker Hub alias (stripping `docker.io/library/` or `docker.io/`).
        let candidates = [
            tag.as_str(),
            tag.strip_prefix("docker.io/library/").unwrap_or(tag.as_str()),
            tag.strip_prefix("docker.io/").unwrap_or(tag.as_str()),
        ];
        for cand in candidates {
            if glob_match(pat, cand) {
                return true;
            }
            let (cand_repo, cand_tag) = split_ref_pattern(cand);
            if glob_match(pat_repo, cand_repo) {
                match pat_tag {
                    None => return true,
                    Some(pt) => {
                        if cand_tag.is_some_and(|ct| glob_match(pt, ct)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn split_ref_pattern(s: &str) -> (&str, Option<&str>) {
    if let Some((repo, _digest)) = s.split_once('@') {
        return (repo, None);
    }
    if let Some(colon) = s.rfind(':') {
        let after_colon = &s[colon + 1..];
        if !after_colon.contains('/') {
            return (&s[..colon], Some(after_colon));
        }
    }
    (s, None)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------
// Signal Parsing
// ---------------------------------------------------------------------------

/// Parses a POSIX signal name (`SIGTERM`, `TERM`, `SIGKILL`, `SIGINT`, ...) or numeric string into its signal number.
pub fn parse_signal_number(raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        return (1..=64).contains(&num).then_some(num);
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    match name {
        "HUP" => Some(1),
        "INT" => Some(2),
        "QUIT" => Some(3),
        "ILL" => Some(4),
        "TRAP" => Some(5),
        "ABRT" | "IOT" => Some(6),
        "BUS" => Some(7),
        "FPE" => Some(8),
        "KILL" => Some(9),
        "USR1" => Some(10),
        "SEGV" => Some(11),
        "USR2" => Some(12),
        "PIPE" => Some(13),
        "ALRM" => Some(14),
        "TERM" => Some(15),
        "CHLD" | "CLD" => Some(17),
        "CONT" => Some(18),
        "STOP" => Some(19),
        "TSTP" => Some(20),
        "WINCH" => Some(28),
        _ => None,
    }
}

pub fn is_sigkill(sig: i32) -> bool {
    sig == 9
}

pub fn is_termination_signal(sig: i32) -> bool {
    matches!(sig, 1 | 2 | 3 | 9 | 15)
}

// ---------------------------------------------------------------------------
// RestartPolicy Helpers
// ---------------------------------------------------------------------------

/// Evaluates whether an exited container should be automatically restarted under Docker's `RestartPolicy`.
pub fn should_restart_container(
    policy: Option<&RestartPolicy>,
    exit_code: i64,
    stopped_by_user: bool,
    restart_count: i64,
) -> bool {
    if stopped_by_user {
        return false;
    }
    let Some(p) = policy else {
        return false;
    };
    let name = p.name.trim().to_ascii_lowercase();
    match name.as_str() {
        "" | "no" => false,
        "always" | "unless-stopped" => true,
        "on-failure" => {
            if exit_code == 0 {
                return false;
            }
            let max_retry = p.maximum_retry_count.unwrap_or(0);
            max_retry <= 0 || restart_count < max_retry
        }
        other => {
            // Support inline `on-failure:N` shorthand as well.
            if let Some(max_str) = other.strip_prefix("on-failure:") {
                if exit_code == 0 {
                    return false;
                }
                let max_retry = max_str
                    .parse::<i64>()
                    .ok()
                    .or(p.maximum_retry_count)
                    .unwrap_or(0);
                max_retry <= 0 || restart_count < max_retry
            } else {
                false
            }
        }
    }
}

/// Computes exponential restart backoff (`100ms * 2^attempt`, capped at 60s).
pub fn restart_backoff_duration(attempt: i64) -> Duration {
    let shift = attempt.clamp(0, 10) as u32;
    let ms = 100u64.saturating_mul(1u64 << shift).min(60_000);
    Duration::from_millis(ms)
}

// ---------------------------------------------------------------------------
// Healthcheck State Machine
// ---------------------------------------------------------------------------

/// Converts a Docker `Healthcheck.Test` vector into an executable command vector.
/// Returns `None` when disabled (`NONE` or empty).
pub fn build_healthcheck_command(test: &[String], guest_os: &str) -> Option<Vec<String>> {
    let first = test.first()?.as_str();
    match first {
        "NONE" => None,
        "CMD" => {
            if test.len() <= 1 {
                None
            } else {
                Some(test[1..].to_vec())
            }
        }
        "CMD-SHELL" => {
            let script = test.get(1)?.clone();
            if guest_os.eq_ignore_ascii_case("windows") {
                Some(vec!["cmd.exe".to_string(), "/C".to_string(), script])
            } else {
                Some(vec!["/bin/sh".to_string(), "-c".to_string(), script])
            }
        }
        _ => Some(test.to_vec()),
    }
}

/// Stateful tracker implementing Docker's Healthcheck status transitions.
#[derive(Debug, Clone)]
pub struct HealthTracker {
    pub state: Health,
    retries: i64,
    start_period: Duration,
    ever_healthy: bool,
}

impl HealthTracker {
    pub fn new(retries: i64, start_period: Duration) -> Self {
        Self {
            state: Health {
                status: "starting".to_string(),
                failing_streak: 0,
                log: Vec::new(),
            },
            retries: retries.max(1),
            start_period,
            ever_healthy: false,
        }
    }

    /// Records a single probe result and returns `Some(new_status)` if `state.status` changed.
    pub fn record_probe(
        &mut self,
        start_rfc3339: String,
        end_rfc3339: String,
        exit_code: i64,
        mut output: String,
        elapsed_since_start: Duration,
    ) -> Option<String> {
        if output.len() > MAX_HEALTH_OUTPUT_BYTES {
            let mut end = MAX_HEALTH_OUTPUT_BYTES;
            while end > 0 && !output.is_char_boundary(end) {
                end -= 1;
            }
            output.truncate(end);
        }

        if self.state.log.len() >= MAX_HEALTH_LOG_ENTRIES {
            self.state.log.remove(0);
        }
        self.state.log.push(HealthcheckResult {
            start: start_rfc3339,
            end: end_rfc3339,
            exit_code,
            output,
        });

        let prev_status = self.state.status.clone();
        if exit_code == 0 {
            self.state.failing_streak = 0;
            self.ever_healthy = true;
            self.state.status = "healthy".to_string();
        } else if !self.ever_healthy && elapsed_since_start < self.start_period {
            // Failures during start_period do not count toward unhealthy retries.
            self.state.status = "starting".to_string();
        } else {
            self.state.failing_streak += 1;
            if self.state.failing_streak >= self.retries {
                self.state.status = "unhealthy".to_string();
            }
        }

        if self.state.status != prev_status {
            Some(self.state.status.clone())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_rfc3339_and_go_durations() {
        let now = 1_700_000_000i64;
        assert_eq!(parse_docker_timestamp_secs("1700000123", now), Some(1_700_000_123));
        assert_eq!(parse_docker_timestamp_secs("1700000123.750", now), Some(1_700_000_123));
        assert_eq!(
            parse_docker_timestamp_millis("1700000123.25", now * 1000),
            Some(1_700_000_123_250)
        );
        assert_eq!(
            parse_docker_timestamp_secs("1970-01-01T00:01:05Z", now),
            Some(65)
        );
        assert_eq!(
            parse_docker_timestamp_secs("1970-01-01T02:01:05+02:00", now),
            Some(65)
        );
        assert_eq!(parse_docker_timestamp_secs("5m", now), Some(now - 300));
        assert_eq!(parse_docker_timestamp_secs("1h30m", now), Some(now - 5400));
        assert_eq!(parse_docker_timestamp_secs("invalid-time", now), None);
    }

    #[test]
    fn parses_signals() {
        assert_eq!(parse_signal_number("SIGTERM"), Some(15));
        assert_eq!(parse_signal_number("term"), Some(15));
        assert_eq!(parse_signal_number("15"), Some(15));
        assert_eq!(parse_signal_number("SIGINT"), Some(2));
        assert_eq!(parse_signal_number("SIGKILL"), Some(9));
        assert_eq!(parse_signal_number("9"), Some(9));
        assert_eq!(parse_signal_number("BOGUS"), None);
    }

    #[test]
    fn evaluates_restart_policy_and_backoff() {
        let p_no = RestartPolicy { name: "no".into(), maximum_retry_count: None };
        let p_always = RestartPolicy { name: "always".into(), maximum_retry_count: None };
        let p_unless = RestartPolicy { name: "unless-stopped".into(), maximum_retry_count: None };
        let p_onfail = RestartPolicy { name: "on-failure".into(), maximum_retry_count: Some(3) };

        assert!(!should_restart_container(Some(&p_no), 1, false, 0));
        assert!(should_restart_container(Some(&p_always), 0, false, 5));
        assert!(!should_restart_container(Some(&p_always), 1, true, 0));
        assert!(should_restart_container(Some(&p_unless), 1, false, 0));
        assert!(!should_restart_container(Some(&p_unless), 1, true, 0));

        assert!(!should_restart_container(Some(&p_onfail), 0, false, 0));
        assert!(should_restart_container(Some(&p_onfail), 1, false, 0));
        assert!(should_restart_container(Some(&p_onfail), 1, false, 2));
        assert!(!should_restart_container(Some(&p_onfail), 1, false, 3));

        assert_eq!(restart_backoff_duration(0), Duration::from_millis(100));
        assert_eq!(restart_backoff_duration(1), Duration::from_millis(200));
        assert_eq!(restart_backoff_duration(2), Duration::from_millis(400));
        assert_eq!(restart_backoff_duration(20), Duration::from_secs(60));
    }

    #[test]
    fn health_tracker_handles_start_period_retries_and_recovery() {
        let mut tracker = HealthTracker::new(2, Duration::from_secs(10));
        assert_eq!(tracker.state.status, "starting");

        // Failure inside start_period does not increment failing_streak or mark unhealthy.
        assert_eq!(
            tracker.record_probe("t0".into(), "t0".into(), 1, "booting".into(), Duration::from_secs(3)),
            None
        );
        assert_eq!(tracker.state.status, "starting");
        assert_eq!(tracker.state.failing_streak, 0);

        // First failure after start_period -> streak 1, still starting (< 2).
        assert_eq!(
            tracker.record_probe("t1".into(), "t1".into(), 1, "err1".into(), Duration::from_secs(12)),
            None
        );
        assert_eq!(tracker.state.failing_streak, 1);

        // Second failure -> transitions to unhealthy!
        assert_eq!(
            tracker.record_probe("t2".into(), "t2".into(), 1, "err2".into(), Duration::from_secs(15)),
            Some("unhealthy".to_string())
        );
        assert_eq!(tracker.state.status, "unhealthy");
        assert_eq!(tracker.state.failing_streak, 2);

        // Success -> transitions to healthy and resets streak!
        assert_eq!(
            tracker.record_probe("t3".into(), "t3".into(), 0, "ok".into(), Duration::from_secs(20)),
            Some("healthy".to_string())
        );
        assert_eq!(tracker.state.status, "healthy");
        assert_eq!(tracker.state.failing_streak, 0);
    }

    #[test]
    fn matches_image_reference_handles_short_canonical_and_globs() {
        let tags = vec![
            "docker.io/library/ubuntu:24.04".to_string(),
            "ghcr.io/oskit/linux:v1".to_string(),
        ];
        assert!(matches_image_reference(&tags, "sha256:abcdef", "ubuntu"));
        assert!(matches_image_reference(&tags, "sha256:abcdef", "ubuntu:24.04"));
        assert!(matches_image_reference(&tags, "sha256:abcdef", "ghcr.io/oskit/*"));
        assert!(!matches_image_reference(&tags, "sha256:abcdef", "alpine"));
    }
}
