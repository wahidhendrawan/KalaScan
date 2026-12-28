//! End-to-end checks of the PDF report: the `scan --format pdf` binary path
//! (stdout and -o file) and the server's `/api/report/{id}/pdf` route.
//! Everything runs offline on the synthetic fixture under tests/fixtures.

use std::path::{Path, PathBuf};

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

/// `kalascan <args>` run from `cwd`.
fn kalascan(cwd: &Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("kalascan runs")
}

fn assert_pdf(pdf: &[u8]) {
    assert!(
        pdf.starts_with(b"%PDF-1.4"),
        "not a PDF 1.4 header: {:?}",
        String::from_utf8_lossy(&pdf[..pdf.len().min(24)])
    );
    assert!(
        pdf.ends_with(b"%%EOF\n"),
        "PDF does not end with %%EOF: {:?}",
        String::from_utf8_lossy(&pdf[pdf.len().saturating_sub(24)..])
    );
    let text = String::from_utf8_lossy(pdf);
    assert!(text.contains("KalaScan Security Report"));
    assert!(text.contains("Risk Assessment"));
    assert!(text.contains("Verdict:"));
    assert!(text.contains("Page 1 of "));
}

#[test]
fn cli_format_pdf_writes_only_the_pdf_to_stdout() {
    let cwd = tempfile::tempdir().unwrap();
    let run = kalascan(
        cwd.path(),
        &["scan", &fixture("suspicious"), "--format", "pdf"],
    );
    assert!(
        run.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_pdf(&run.stdout);
    // Nothing is printed around the binary report on stdout.
    let text = String::from_utf8_lossy(&run.stdout);
    assert!(!text.contains("Report successfully saved"));
    assert!(!text.contains("Risk score:"));
}

#[test]
fn cli_format_pdf_to_a_file_is_binary_and_announces_the_path() {
    let cwd = tempfile::tempdir().unwrap();
    let path: PathBuf = cwd.path().join("report.pdf");
    let run = kalascan(
        cwd.path(),
        &[
            "scan",
            &fixture("suspicious"),
            "--format",
            "PDF",
            "-o",
            path.to_str().unwrap(),
        ],
    );
    assert!(
        run.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("Report successfully saved to"),
        "{}",
        stdout
    );
    // The text outcome line stays on stdout, the PDF itself does not.
    assert!(stdout.contains("Risk score:"), "{}", stdout);
    assert!(!stdout.contains("%PDF-"));

    let pdf = std::fs::read(&path).unwrap();
    assert_pdf(&pdf);
}

// ── Server report route ──────────────────────────────────────────────────

struct Server {
    child: std::process::Child,
    base: String,
    // Kept alive so the database and server.log live as long as the server.
    _cwd: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_server() -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cwd = tempfile::tempdir().unwrap();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd.path())
        .env_remove("KALASCAN_TOKEN")
        .env("RUST_LOG", "off")
        .stderr(std::fs::File::create(cwd.path().join("server.log")).unwrap())
        .args(["serve", "--addr", &format!("127.0.0.1:{}", port)])
        .spawn()
        .unwrap();
    let server = Server {
        child,
        base: format!("http://127.0.0.1:{}", port),
        _cwd: cwd,
    };
    for _ in 0..100 {
        if reqwest::get(format!("{}/healthz", server.base))
            .await
            .is_ok()
        {
            return server;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("server did not come up on {}", server.base);
}

/// A one-file .vsix as the body of a `multipart/form-data; boundary=kalascan-test` upload.
fn upload_body() -> Vec<u8> {
    use std::io::Write;
    let mut zip_bytes = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut zip_bytes);
    writer
        .start_file("extension/a.js", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"eval(atob('YWxlcnQoMSk='));\n").unwrap();
    writer.finish().unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(
        b"--kalascan-test\r\nContent-Disposition: form-data; name=\"file\"; \
        filename=\"a.vsix\"\r\nContent-Type: application/zip\r\n\r\n",
    );
    body.extend_from_slice(zip_bytes.get_ref());
    body.extend_from_slice(b"\r\n--kalascan-test--\r\n");
    body
}

#[tokio::test]
async fn server_report_route_serves_pdf_and_the_error_names_it() {
    let server = start_server().await;
    let http = reqwest::Client::new();
    let queued: serde_json::Value = http
        .post(format!("{}/api/scan/upload", server.base))
        .header(
            "content-type",
            "multipart/form-data; boundary=kalascan-test",
        )
        .body(upload_body())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = queued["result_id"].as_str().expect("result_id").to_string();
    let mut status = serde_json::Value::Null;
    for _ in 0..100 {
        status = http
            .get(format!("{}/api/scan/{}/status", server.base, id))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if status["done"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(status["status"], "completed", "{}", status);

    let response = http
        .get(format!("{}/api/report/{}/pdf", server.base, id))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/pdf"
    );
    let disposition = response
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.contains("attachment") && disposition.contains("report.pdf"),
        "{}",
        disposition
    );
    let pdf = response.bytes().await.unwrap();
    assert_pdf(&pdf);
    // The report served is the stored scan, not a placeholder.
    let text = String::from_utf8_lossy(&pdf);
    assert!(
        text.contains(&format!("Scan ID: {}", id)),
        "scan id missing"
    );

    // An unknown format is refused with the list that includes pdf.
    let unknown = http
        .get(format!("{}/api/report/{}/nope", server.base, id))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 400);
    let body: serde_json::Value = unknown.json().await.unwrap();
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("'pdf'"), "{}", error);
}
