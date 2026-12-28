//! CLI checks for the hunting / SOC export formats (`sigma`, `suricata`,
//! `kql`, `spl`, `eql`). Everything runs offline on a synthetic target.

use assert_cmd::Command;
use std::path::Path;

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

/// `kalascan scan <args>` run from an empty temp dir.
fn scan(cwd: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd)
        .arg("scan")
        .args(args)
        .assert()
}

fn stderr(run: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&run.get_output().stderr).to_string()
}

/// A synthetic JS file with an eval() finding and two external URLs: one
/// domain and one IP (stored as kind `ip` by the IOC extractor).
fn target_with_indicators() -> tempfile::TempDir {
    let target = tempfile::tempdir().unwrap();
    std::fs::write(
        target.path().join("loader.js"),
        concat!(
            "const c2 = 'https://evil.example/api/webhook';\n",
            "const backup = 'http://91.92.242.133/support';\n",
            "eval(c2 + backup);\n",
        ),
    )
    .unwrap();
    target
}

#[test]
fn every_hunting_format_prints_its_document() {
    let dir = tempfile::tempdir().unwrap();
    let target = target_with_indicators();
    let target = target.path().to_str().unwrap();

    let cases: [(&str, &[&str]); 5] = [
        (
            "sigma",
            &[
                "KalaScan Sigma rules",
                "title: \"KalaScan indicator: https://evil.example/api/webhook\"",
                "title: \"KalaScan indicator: 91.92.242.133\"",
                "category: proxy",
                "cs-host: \"evil.example\"",
                "c-uri|contains: \"/api/webhook\"",
                "category: network",
                "destination.ip: \"91.92.242.133\"",
                "detection:",
                "condition: selection",
                "condition: keywords",
            ],
        ),
        (
            "suricata",
            &[
                "KalaScan Suricata rules",
                "alert ip any any -> 91.92.242.133 any",
                "alert http any any -> any any",
                "http.host; content:\"evil.example\"; nocase;",
                "http.uri; content:\"/api/webhook\"; nocase;",
                "rev:1;",
                "sid:",
                "metadata: kalascan_scan",
            ],
        ),
        (
            "kql",
            &[
                "KalaScan hunting queries (KQL)",
                "let kalascan_ips = dynamic([\"91.92.242.133\"]);",
                "let kalascan_domains = dynamic([\"evil.example\"]);",
                "DeviceNetworkEvents",
                "DnsEvents",
                "kalascan_finding_keywords",
                "DeviceProcessEvents",
            ],
        ),
        (
            "spl",
            &[
                "KalaScan hunting searches (Splunk SPL)",
                "index=* earliest=-30d",
                "| search (",
                "| stats count",
            ],
        ),
        (
            "eql",
            &[
                "KalaScan hunting queries (Elastic EQL)",
                "network where destination.ip == \"91.92.242.133\"",
                "network where url.full == \"https://evil.example/api/webhook\"",
                "process where process.command_line : \"*",
            ],
        ),
    ];

    for (format, markers) in cases {
        let run = scan(dir.path(), &[target, "--format", format]).success();
        let out = String::from_utf8_lossy(&run.get_output().stdout);
        assert!(
            out.contains("KalaScan scan "),
            "{}: missing scan header\n{}",
            format,
            out
        );
        assert!(
            out.contains(&format!("Target: {}", target)),
            "{}: missing target\n{}",
            format,
            out
        );
        for marker in markers {
            assert!(
                out.contains(marker),
                "{}: missing {:?}\n{}",
                format,
                marker,
                out
            );
        }
    }
}

#[test]
fn sigma_output_can_be_written_to_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("rules.yml");
    let run = scan(
        dir.path(),
        &[
            &fixture("suspicious"),
            "--format",
            "sigma",
            "--output",
            out.to_str().unwrap(),
        ],
    )
    .success();
    let stdout = String::from_utf8_lossy(&run.get_output().stdout);
    assert!(
        stdout.contains("Report successfully saved to"),
        "{}",
        stdout
    );
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("KalaScan Sigma rules"), "{}", text);
    assert!(
        text.contains("title: \"KalaScan finding: eval() Usage\""),
        "{}",
        text
    );
    assert!(text.contains("logsource:"), "{}", text);
}

#[test]
fn an_unknown_format_is_still_an_error_not_a_text_report() {
    let dir = tempfile::tempdir().unwrap();
    let run = scan(
        dir.path(),
        &[&fixture("suspicious"), "--format", "not-a-format"],
    )
    .failure();
    assert!(stderr(&run).contains("invalid value"), "{}", stderr(&run));
    assert!(run.get_output().stdout.is_empty());
}

#[test]
fn a_clean_scan_still_emits_a_safe_document() {
    let dir = tempfile::tempdir().unwrap();
    for format in ["sigma", "suricata", "kql", "spl", "eql"] {
        let run = scan(dir.path(), &[&fixture("clean"), "--format", format]).success();
        let out = String::from_utf8_lossy(&run.get_output().stdout);
        assert!(out.contains("KalaScan scan "), "{}: {}", format, out);
        assert!(
            out.contains("Risk score: "),
            "{}: missing risk score\n{}",
            format,
            out
        );
    }
}
