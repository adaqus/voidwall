use lazy_static::lazy_static;
use prometheus::{
    self, Gauge, HistogramVec, IntCounterVec, histogram_opts, opts, register_gauge,
    register_histogram_vec, register_int_counter_vec,
};

use crate::config::{AppConfig, BUILTIN_PII_GUARD_NAME, GuardClass};
use crate::engine::{CacheLookups, DecodedRuns, ScanResult};

/// The bucket bounds of [`REQUEST_DURATION_SECONDS`] in seconds: the crate
/// defaults up to 10, then up to 300 for a long upstream exchange.
const REQUEST_DURATION_BUCKETS: [f64; 15] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

lazy_static! {
    /// PII detections by kind, mode, route, and direction.
    pub static ref DETECTIONS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!("voidwall_pii_detections_total", "Total PII detections"),
        &["pii_kind", "mode", "route", "direction"]
    )
    .unwrap();

    /// Requests/responses blocked due to PII detection.
    pub static ref BLOCKED_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!("voidwall_pii_blocked_total", "Total blocked requests/responses"),
        &["mode", "route", "direction"]
    )
    .unwrap();

    /// Messages in which a guard reported findings, by guard, mode, route, and
    /// direction. One increment per guard per message, however many findings.
    /// The guard name comes from configuration, never from a request.
    pub static ref GUARD_DETECTIONS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!(
            "voidwall_detections_total",
            "Total messages in which a guard reported findings"
        ),
        &["guard", "mode", "route", "direction"]
    )
    .unwrap();

    /// Messages the proxy stopped: a detection, or a fail_close error.
    pub static ref MESSAGES_BLOCKED_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!("voidwall_blocked_total", "Total messages the proxy stopped"),
        &["mode", "route", "direction"]
    )
    .unwrap();

    /// Total HTTP requests processed.
    pub static ref REQUESTS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!("voidwall_requests_total", "Total HTTP requests"),
        &["mode", "route", "method", "status"]
    )
    .unwrap();

    /// Request processing duration in seconds.
    pub static ref REQUEST_DURATION_SECONDS: HistogramVec = register_histogram_vec!(
        histogram_opts!(
            "voidwall_request_duration_seconds",
            "Request processing duration in seconds",
            REQUEST_DURATION_BUCKETS.to_vec()
        ),
        &["mode", "route"]
    )
    .unwrap();

    /// Errors with fail-open/fail-close outcome.
    pub static ref ERRORS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!("voidwall_errors_total", "Total errors by outcome and reason"),
        &["outcome", "reason"]
    )
    .unwrap();

    /// Values a decoder skipped on purpose without a scan, by reason.
    pub static ref UNSCANNED_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!(
            "voidwall_unscanned_total",
            "Total values skipped without a scan, by reason"
        ),
        &["mode", "route", "direction", "reason"]
    )
    .unwrap();

    /// Streams the reverse proxy stopped after a byte of the body reached the
    /// client, by reason. The reason comes from [`CutReason`] only.
    pub static ref STREAMS_CUT_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!(
            "voidwall_streams_cut_total",
            "Total streams stopped after their first byte, by reason"
        ),
        &["mode", "route", "reason"]
    )
    .unwrap();

    /// Encoded runs in request bodies that the engine decoded for the guards,
    /// by encoding. A run that both views kept counts once. The encoding comes
    /// from [`crate::engine::Encoding`] only.
    pub static ref DECODED_RUNS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!(
            "voidwall_decoded_runs_total",
            "Total encoded runs decoded for the guards, by encoding"
        ),
        &["mode", "route", "direction", "encoding"]
    )
    .unwrap();

    /// Verdict cache lookups, one per request unit and selected guard
    /// interested in it, by `result` (`hit` or `miss`). A response is never
    /// looked up, so the family has no `direction`.
    pub static ref VERDICT_CACHE_LOOKUPS_TOTAL: IntCounterVec = register_int_counter_vec!(
        opts!(
            "voidwall_verdict_cache_lookups_total",
            "Total verdict cache lookups, by guard and result"
        ),
        &["guard", "mode", "route", "result"]
    )
    .unwrap();

    // --- Process metrics ---

    pub static ref PROCESS_RSS_BYTES: Gauge = register_gauge!(
        "process_resident_memory_bytes",
        "Resident memory size in bytes"
    )
    .unwrap();

    pub static ref PROCESS_VSIZE_BYTES: Gauge = register_gauge!(
        "process_virtual_memory_bytes",
        "Virtual memory size in bytes"
    )
    .unwrap();

    pub static ref PROCESS_CPU_SECONDS: Gauge = register_gauge!(
        "process_cpu_seconds_total",
        "Total user and system CPU time spent in seconds"
    )
    .unwrap();

    pub static ref PROCESS_OPEN_FDS: Gauge = register_gauge!(
        "process_open_fds",
        "Number of open file descriptors"
    )
    .unwrap();

    pub static ref PROCESS_THREADS: Gauge = register_gauge!(
        "process_threads",
        "Number of OS threads in the process"
    )
    .unwrap();
}

/// The guards whose findings the `voidwall_pii_*` families count: the built-in
/// `pii` guard and every model guard with `class = "pii"`.
///
/// Built once at startup from configuration, so the set cannot grow with
/// traffic. Every increment of a PII family asks it which findings count.
#[derive(Debug, Clone)]
pub struct PiiGuards(Vec<String>);

impl PiiGuards {
    pub fn from_config(config: &AppConfig) -> Self {
        let mut names = vec![BUILTIN_PII_GUARD_NAME.to_owned()];
        names.extend(
            config
                .guards
                .iter()
                .filter(|(_, g)| g.class == Some(GuardClass::Pii))
                .map(|(name, _)| name.clone()),
        );
        Self(names)
    }

    /// The built-in `pii` guard and `names`, as if each were a model guard
    /// with `class = "pii"`. Tests only — production sets come from
    /// configuration.
    #[cfg(test)]
    pub(crate) fn with_model_guards(names: &[&str]) -> Self {
        let mut set = Self::from_config(&AppConfig::default());
        set.0.extend(names.iter().map(|&n| n.to_owned()));
        set
    }

    /// The kinds the PII guards found, sorted by name and holding each kind
    /// once however many findings, and however many PII guards, reported it.
    pub fn kinds(&self, scan_result: &ScanResult) -> Vec<String> {
        scan_result.kinds_where(|guard| self.0.iter().any(|name| name == guard))
    }
}

/// Record a PII detection.
pub fn inc_detection(pii_kind: &str, mode: &str, route: &str, direction: &str) {
    DETECTIONS_TOTAL
        .with_label_values(&[pii_kind, mode, route, direction])
        .inc();
}

/// Record a blocked request or response.
pub fn inc_blocked(mode: &str, route: &str, direction: &str) {
    BLOCKED_TOTAL
        .with_label_values(&[mode, route, direction])
        .inc();
}

/// Record a message in which `guard` reported findings.
pub fn inc_guard_detection(guard: &str, mode: &str, route: &str, direction: &str) {
    GUARD_DETECTIONS_TOTAL
        .with_label_values(&[guard, mode, route, direction])
        .inc();
}

/// Record a message the proxy stopped, whatever stopped it.
pub fn inc_message_blocked(mode: &str, route: &str, direction: &str) {
    MESSAGES_BLOCKED_TOTAL
        .with_label_values(&[mode, route, direction])
        .inc();
}

/// Record a completed request.
pub fn inc_request(mode: &str, route: &str, method: &str, status: &str) {
    REQUESTS_TOTAL
        .with_label_values(&[mode, route, method, status])
        .inc();
}

/// Observe request duration in seconds.
pub fn observe_duration(mode: &str, route: &str, duration_secs: f64) {
    REQUEST_DURATION_SECONDS
        .with_label_values(&[mode, route])
        .observe(duration_secs);
}

/// Record an error with its outcome (passed/blocked) and reason.
pub fn inc_error(outcome: &str, reason: &str) {
    ERRORS_TOTAL.with_label_values(&[outcome, reason]).inc();
}

/// Why a decoder skipped a value without a scan. The `reason` label of
/// `voidwall_unscanned_total` comes from this fixed set only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnscannedReason {
    /// A base64 value: an inline image, audio, or file.
    EncodedData,
}

impl UnscannedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            UnscannedReason::EncodedData => "encoded_data",
        }
    }
}

/// Record `count` values skipped without a scan.
pub fn inc_unscanned(
    mode: &str,
    route: &str,
    direction: &str,
    reason: UnscannedReason,
    count: u64,
) {
    UNSCANNED_TOTAL
        .with_label_values(&[mode, route, direction, reason.as_str()])
        .inc_by(count);
}

/// Record the encoded runs the engine decoded in one message. An encoding
/// with no run is not touched.
pub fn inc_decoded_runs(mode: &str, route: &str, direction: &str, runs: DecodedRuns) {
    for (encoding, count) in runs.iter() {
        DECODED_RUNS_TOTAL
            .with_label_values(&[mode, route, direction, encoding.as_str()])
            .inc_by(count);
    }
}

/// Record the verdict cache lookups of one request. A guard with no hit, or
/// no miss, leaves that series untouched.
pub fn inc_verdict_cache_lookups(mode: &str, route: &str, lookups: &CacheLookups) {
    for lookup in lookups.iter() {
        for (result, count) in [("hit", lookup.hits), ("miss", lookup.misses)] {
            if count > 0 {
                VERDICT_CACHE_LOOKUPS_TOTAL
                    .with_label_values(&[&lookup.guard, mode, route, result])
                    .inc_by(count);
            }
        }
    }
}

/// Why a stream was stopped. The `reason` label of
/// `voidwall_streams_cut_total` comes from this fixed set only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutReason {
    /// A guard reported a finding.
    Detection,
    /// A guard error under `fail_close`.
    ScanError,
    /// The idle timeout expired.
    IdleTimeout,
    /// The stream passed `max_body_size`.
    TooLarge,
    /// The upstream connection failed before the body ended.
    UpstreamError,
    /// A `data:` payload did not parse, under `fail_close`.
    MalformedBody,
    /// A content part of an unknown type, under `fail_close`.
    UnscannableContent,
}

impl CutReason {
    pub fn as_str(self) -> &'static str {
        match self {
            CutReason::Detection => "detection",
            CutReason::ScanError => "scan_error",
            CutReason::IdleTimeout => "idle_timeout",
            CutReason::TooLarge => "too_large",
            CutReason::UpstreamError => "upstream_error",
            CutReason::MalformedBody => "malformed_body",
            CutReason::UnscannableContent => "unscannable_content",
        }
    }
}

/// Record a stream stopped after its first byte.
pub fn inc_stream_cut(mode: &str, route: &str, reason: CutReason) {
    STREAMS_CUT_TOTAL
        .with_label_values(&[mode, route, reason.as_str()])
        .inc();
}

/// Update process metrics from /proc/self. Called on each /metrics scrape.
pub fn update_process_metrics() {
    let page_size = procfs::page_size();

    if let Ok(me) = procfs::process::Process::myself() {
        if let Ok(stat) = me.stat() {
            PROCESS_RSS_BYTES.set((stat.rss as f64) * (page_size as f64));
            PROCESS_VSIZE_BYTES.set(stat.vsize as f64);
            let ticks_per_sec = procfs::ticks_per_second() as f64;
            let cpu_secs = (stat.utime as f64 + stat.stime as f64) / ticks_per_sec;
            PROCESS_CPU_SECONDS.set(cpu_secs);
            PROCESS_THREADS.set(stat.num_threads as f64);
        }

        if let Ok(fds) = me.fd_count() {
            PROCESS_OPEN_FDS.set(fds as f64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    // --- The guards the PII families count ---

    use std::sync::Arc;

    use crate::engine::{Finding, Span, UnitId};

    /// A config holding the model guard `ml` with `class_line`, and the
    /// model guard `other` with no class.
    fn config_with_ml_guard(class_line: &str) -> AppConfig {
        let guard = |name: &str, extra: &str| {
            format!(
                r#"
[guards.{name}]
adapter = "token_classifier"
model_path = "/m"
tokenizer_path = "/t"
config_path = "/c"
max_tokens = 512
labels = ["PERSON_NAME"]
{extra}
"#
            )
        };
        let toml = format!("{}{}", guard("ml", class_line), guard("other", ""));
        toml::from_str(&toml).expect("the test config parses")
    }

    fn scan_result(findings: &[(&str, &str)]) -> ScanResult {
        ScanResult::new(
            findings
                .iter()
                .enumerate()
                .map(|(i, (guard, kind))| {
                    Finding::spanned(
                        UnitId(0),
                        *kind,
                        Arc::<str>::from(*guard),
                        Span::new(i * 10, i * 10 + 4),
                    )
                })
                .collect(),
        )
    }

    #[test_case(r#"class = "pii""#, &["EMAIL", "PERSON_NAME"] ; "a pii class guard counts")]
    #[test_case("", &["EMAIL"] ; "a classless guard does not count")]
    fn pii_guards_hold_the_pii_guard_and_every_pii_class_guard(
        class_line: &str,
        expected: &[&str],
    ) {
        let pii_guards = PiiGuards::from_config(&config_with_ml_guard(class_line));
        let result = scan_result(&[
            ("pii", "EMAIL"),
            ("ml", "PERSON_NAME"),
            ("other", "PROMPT_INJECTION"),
        ]);
        assert_eq!(pii_guards.kinds(&result), expected);
    }

    #[test]
    fn a_kind_two_pii_guards_report_is_listed_once() {
        let pii_guards = PiiGuards::from_config(&config_with_ml_guard(r#"class = "pii""#));
        let result = scan_result(&[
            ("pii", "PERSON_NAME"),
            ("ml", "PERSON_NAME"),
            ("ml", "PERSON_NAME"),
        ]);
        assert_eq!(pii_guards.kinds(&result), ["PERSON_NAME"]);
    }

    #[test_case("Email", "reverse_proxy", "/api", "request" ; "email on reverse proxy request")]
    #[test_case("UsPhoneNumber", "forward_proxy", "global", "response" ; "phone on forward proxy response")]
    #[test_case("IpAddress", "http_api", "global", "request" ; "ip on http api request")]
    fn inc_detection_increments(pii_kind: &str, mode: &str, route: &str, direction: &str) {
        let before = DETECTIONS_TOTAL
            .with_label_values(&[pii_kind, mode, route, direction])
            .get();
        inc_detection(pii_kind, mode, route, direction);
        let after = DETECTIONS_TOTAL
            .with_label_values(&[pii_kind, mode, route, direction])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case("forward_proxy", "global", "request" ; "forward proxy request")]
    #[test_case("reverse_proxy", "/payments", "response" ; "reverse proxy response")]
    fn inc_blocked_increments(mode: &str, route: &str, direction: &str) {
        let before = BLOCKED_TOTAL
            .with_label_values(&[mode, route, direction])
            .get();
        inc_blocked(mode, route, direction);
        let after = BLOCKED_TOTAL
            .with_label_values(&[mode, route, direction])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case("pii", "reverse_proxy", "/api", "request" ; "pii guard on reverse proxy request")]
    #[test_case("injection", "http_api", "global", "request" ; "configured guard on http api")]
    fn inc_guard_detection_increments(guard: &str, mode: &str, route: &str, direction: &str) {
        let before = GUARD_DETECTIONS_TOTAL
            .with_label_values(&[guard, mode, route, direction])
            .get();
        inc_guard_detection(guard, mode, route, direction);
        let after = GUARD_DETECTIONS_TOTAL
            .with_label_values(&[guard, mode, route, direction])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case("reverse_proxy", "/api", "request" ; "reverse proxy request")]
    #[test_case("reverse_proxy", "/payments", "response" ; "reverse proxy response")]
    fn inc_message_blocked_increments(mode: &str, route: &str, direction: &str) {
        let before = MESSAGES_BLOCKED_TOTAL
            .with_label_values(&[mode, route, direction])
            .get();
        inc_message_blocked(mode, route, direction);
        let after = MESSAGES_BLOCKED_TOTAL
            .with_label_values(&[mode, route, direction])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case(CutReason::Detection, "detection")]
    #[test_case(CutReason::ScanError, "scan_error")]
    #[test_case(CutReason::IdleTimeout, "idle_timeout")]
    #[test_case(CutReason::TooLarge, "too_large")]
    #[test_case(CutReason::UpstreamError, "upstream_error")]
    #[test_case(CutReason::MalformedBody, "malformed_body")]
    #[test_case(CutReason::UnscannableContent, "unscannable_content")]
    fn inc_stream_cut_increments_its_reason(reason: CutReason, label: &str) {
        let route = "/metrics-stream-cut";
        let before = STREAMS_CUT_TOTAL
            .with_label_values(&["reverse_proxy", route, label])
            .get();
        inc_stream_cut("reverse_proxy", route, reason);
        let after = STREAMS_CUT_TOTAL
            .with_label_values(&["reverse_proxy", route, label])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case("http_api", "global", "POST", "200" ; "http api post 200")]
    #[test_case("reverse_proxy", "/api", "GET", "403" ; "reverse proxy get 403")]
    fn inc_request_increments(mode: &str, route: &str, method: &str, status: &str) {
        let before = REQUESTS_TOTAL
            .with_label_values(&[mode, route, method, status])
            .get();
        inc_request(mode, route, method, status);
        let after = REQUESTS_TOTAL
            .with_label_values(&[mode, route, method, status])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test_case("reverse_proxy", "/api", 0.042 ; "reverse proxy duration")]
    #[test_case("http_api", "global", 1.5 ; "http api duration")]
    fn observe_duration_records(mode: &str, route: &str, secs: f64) {
        let before = REQUEST_DURATION_SECONDS
            .with_label_values(&[mode, route])
            .get_sample_count();
        observe_duration(mode, route, secs);
        let after = REQUEST_DURATION_SECONDS
            .with_label_values(&[mode, route])
            .get_sample_count();
        assert_eq!(after, before + 1);
    }

    /// The finite bucket bounds and their cumulative counts of one series.
    fn duration_buckets(route: &str) -> Vec<(f64, u64)> {
        use prometheus::core::Metric;
        REQUEST_DURATION_SECONDS
            .with_label_values(&["reverse_proxy", route])
            .metric()
            .get_histogram()
            .get_bucket()
            .iter()
            .map(|b| (b.upper_bound(), b.cumulative_count()))
            .collect()
    }

    #[test]
    fn duration_buckets_reach_300_seconds() {
        let bounds: Vec<f64> = duration_buckets("/test-bounds")
            .into_iter()
            .map(|(bound, _)| bound)
            .collect();
        assert_eq!(
            bounds,
            [
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0,
                300.0
            ]
        );
    }

    #[test]
    fn a_45_second_request_lands_in_the_60_second_bucket() {
        let route = "/test-45-seconds";
        let count = |le: f64| {
            duration_buckets(route)
                .into_iter()
                .find(|&(bound, _)| bound == le)
                .map(|(_, count)| count)
        };
        let (le30, le60) = (count(30.0).unwrap_or(0), count(60.0).unwrap_or(0));
        observe_duration("reverse_proxy", route, 45.0);
        assert_eq!(count(30.0), Some(le30), "le=30 counts it");
        assert_eq!(count(60.0), Some(le60 + 1), "le=60 misses it");
    }

    #[test_case("passed", "scanner_failure" ; "fail open scanner")]
    #[test_case("blocked", "body_too_large" ; "fail close body size")]
    fn inc_error_increments(outcome: &str, reason: &str) {
        let before = ERRORS_TOTAL.with_label_values(&[outcome, reason]).get();
        inc_error(outcome, reason);
        let after = ERRORS_TOTAL.with_label_values(&[outcome, reason]).get();
        assert_eq!(after, before + 1);
    }

    #[test]
    fn inc_unscanned_increments_with_four_labels() {
        let labels = ["http_api", "/test-unscanned", "request", "encoded_data"];
        let before = UNSCANNED_TOTAL.with_label_values(&labels).get();
        inc_unscanned(
            "http_api",
            "/test-unscanned",
            "request",
            UnscannedReason::EncodedData,
            2,
        );
        assert_eq!(UNSCANNED_TOTAL.with_label_values(&labels).get(), before + 2);
    }

    #[test]
    fn inc_decoded_runs_increments_each_encoding_by_its_count() {
        use crate::engine::Encoding;
        let route = "/test-decoded-runs";
        let get = |encoding: &str| {
            DECODED_RUNS_TOTAL
                .with_label_values(&["reverse_proxy", route, "request", encoding])
                .get()
        };
        let before = [get("base64"), get("base64url"), get("hex")];
        let mut runs = DecodedRuns::default();
        runs.add(Encoding::Base64);
        runs.add(Encoding::Hex);
        runs.add(Encoding::Hex);
        inc_decoded_runs("reverse_proxy", route, "request", runs);
        assert_eq!(
            [get("base64"), get("base64url"), get("hex")],
            [before[0] + 1, before[1], before[2] + 2]
        );
    }

    #[test]
    fn inc_verdict_cache_lookups_counts_hits_and_misses_by_guard() {
        use crate::engine::GuardLookups;
        let route = "/test-verdict-cache";
        let get = |guard: &str, result: &str| {
            VERDICT_CACHE_LOOKUPS_TOTAL
                .with_label_values(&[guard, "reverse_proxy", route, result])
                .get()
        };
        let before = [
            get("pii", "hit"),
            get("pii", "miss"),
            get("model", "hit"),
            get("model", "miss"),
        ];
        let lookups = CacheLookups::from(vec![
            GuardLookups {
                guard: "pii".into(),
                hits: 2,
                misses: 1,
            },
            GuardLookups {
                guard: "model".into(),
                hits: 0,
                misses: 3,
            },
        ]);
        inc_verdict_cache_lookups("reverse_proxy", route, &lookups);
        assert_eq!(
            [
                get("pii", "hit"),
                get("pii", "miss"),
                get("model", "hit"),
                get("model", "miss")
            ],
            [before[0] + 2, before[1] + 1, before[2], before[3] + 3]
        );
        let family = prometheus::gather()
            .into_iter()
            .find(|f| f.name() == "voidwall_verdict_cache_lookups_total")
            .expect("the family is registered");
        let labels: Vec<&str> = family.get_metric()[0]
            .get_label()
            .iter()
            .map(|l| l.name())
            .collect();
        assert_eq!(labels, ["guard", "mode", "result", "route"]);
    }

    #[test]
    fn different_labels_are_independent() {
        let email_before = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-independent", "request"])
            .get();
        let phone_before = DETECTIONS_TOTAL
            .with_label_values(&[
                "UsPhoneNumber",
                "reverse_proxy",
                "/test-independent",
                "request",
            ])
            .get();

        inc_detection("Email", "reverse_proxy", "/test-independent", "request");

        let email_after = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-independent", "request"])
            .get();
        let phone_after = DETECTIONS_TOTAL
            .with_label_values(&[
                "UsPhoneNumber",
                "reverse_proxy",
                "/test-independent",
                "request",
            ])
            .get();

        assert_eq!(email_after, email_before + 1);
        assert_eq!(phone_after, phone_before);
    }

    #[test]
    fn direction_labels_are_independent() {
        let req_before = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-direction", "request"])
            .get();
        let resp_before = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-direction", "response"])
            .get();

        inc_detection("Email", "reverse_proxy", "/test-direction", "request");

        let req_after = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-direction", "request"])
            .get();
        let resp_after = DETECTIONS_TOTAL
            .with_label_values(&["Email", "reverse_proxy", "/test-direction", "response"])
            .get();

        assert_eq!(req_after, req_before + 1);
        assert_eq!(resp_after, resp_before);
    }
}
