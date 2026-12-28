//! End-to-end checks for the Go, Maven, NuGet, RubyGems and Composer
//! manifests in `kalascan sbom`, `/api/sbom` and the default scan.
//!
//! Everything runs offline on synthetic files in temporary directories: no
//! real malware, no registry/OSV calls and no network beyond loopback.

use serde_json::Value;
use std::path::Path;
use std::process::{Child, Command, Output};
use std::time::Duration;

fn kalascan(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd)
        .env_remove("KALASCAN_HOME")
        .env_remove("KALASCAN_TOKEN")
        .args(args)
        .output()
        .expect("kalascan runs")
}

fn stdout_json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON on stdout")
}

fn write(path: &Path, name: &str, text: &str) {
    std::fs::write(path.join(name), text).unwrap();
}

/// A project carrying one manifest/lockfile per supported ecosystem, with
/// exact and non-exact entries, duplicates, local/git sections and ranges
/// that must be left out.
fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}"#,
    );
    write(
        root,
        "go.mod",
        "module example.com/app\n\n\
         go 1.22\n\n\
         require (\n\
             github.com/gin-gonic/gin v1.9.1\n\
             golang.org/x/text v0.14.0 // indirect\n\
             github.com/local/mod v1.0.0\n\
         )\n\n\
         replace github.com/local/mod => ../local\n",
    );
    write(
        root,
        "go.sum",
        "github.com/gin-gonic/gin v1.9.1 h1:abc\n\
         github.com/gin-gonic/gin v1.9.1/go.mod h1:def\n\
         golang.org/x/text v0.14.0 h1:ghi\n",
    );
    write(
        root,
        "pom.xml",
        r#"<project>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.2.3</version>
  <properties>
    <spring.version>6.1.4</spring.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>unresolved</artifactId>
      <version>${missing.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>ranged</artifactId>
      <version>[1.0,2.0)</version>
    </dependency>
  </dependencies>
</project>"#,
    );
    write(
        root,
        "packages.lock.json",
        r#"{
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"},
              "Local.Project": {"type": "Project", "resolved": "1.0.0"}
            }
          }
        }"#,
    );
    write(
        root,
        "App.csproj",
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog" Version="3.1.1" />
    <PackageReference Include="Range.Pkg" Version="[1.0.0,2.0.0)" />
    <PackageReference Include="Wildcard.Pkg" Version="1.*" />
  </ItemGroup>
</Project>"#,
    );
    write(
        root,
        "Gemfile.lock",
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (7.0.4)\n      actionview (= 7.0.4)\n    nokogiri (1.16.5-arm64-darwin)\n\nGIT\n  remote: https://github.com/example/git-gem.git\n  specs:\n    git-gem (1.0.0)\n\nPATH\n  remote: .\n  specs:\n    local-gem (2.0.0)\n\nDEPENDENCIES\n  actionpack (~> 7.0)\n",
    );
    write(
        root,
        "composer.lock",
        r#"{
          "packages": [
            {"name": "monolog/monolog", "version": "v3.5.0"},
            {"name": "guzzlehttp/guzzle", "version": "7.8.1"},
            {"name": "acme/dev", "version": "dev-main"},
            {"name": "acme/local", "version": "1.0.0", "dist": {"type": "path", "url": "../local"}}
          ],
          "packages-dev": [
            {"name": "phpunit/phpunit", "version": "10.5.20"}
          ]
        }"#,
    );
    dir
}

fn components(sbom: &Value) -> &[Value] {
    sbom["components"].as_array().expect("components array")
}

fn find<'a>(sbom: &'a Value, name: &str) -> &'a Value {
    let names: Vec<&str> = components(sbom)
        .iter()
        .map(|c| c["name"].as_str().unwrap_or_default())
        .collect();
    components(sbom)
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("missing component {name:?} in {names:?}"))
}

fn manifest_of(component: &Value) -> &str {
    component["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "kalascan:manifest")
        .and_then(|p| p["value"].as_str())
        .unwrap_or_default()
}

#[test]
fn sbom_includes_every_ecosystem_with_its_purl_and_manifest() {
    let project = fixture();
    let cwd = tempfile::tempdir().unwrap();
    let out = kalascan(cwd.path(), &["sbom", project.path().to_str().unwrap()]);
    let sbom = stdout_json(&out);
    assert_eq!(sbom["bomFormat"], "CycloneDX");

    let names: Vec<&str> = components(&sbom)
        .iter()
        .map(|c| c["name"].as_str().unwrap_or_default())
        .collect();
    // 1 npm + 2 Go + 2 Maven + 2 NuGet + 2 RubyGems + 3 Packagist.
    assert_eq!(components(&sbom).len(), 12, "{names:?}");
    for absent in [
        "github.com/local/mod",
        "com.example:unresolved",
        "com.example:ranged",
        "Local.Project",
        "Range.Pkg",
        "Wildcard.Pkg",
        "git-gem",
        "local-gem",
        "acme/dev",
        "acme/local",
    ] {
        assert!(
            !names.contains(&absent),
            "{absent} should be skipped: {names:?}"
        );
    }
    assert_eq!(
        names
            .iter()
            .filter(|n| **n == "github.com/gin-gonic/gin")
            .count(),
        1,
        "go.mod and go.sum deduplicate: {names:?}"
    );

    for (name, version, purl, manifest) in [
        (
            "lodash",
            "4.17.21",
            "pkg:npm/lodash@4.17.21",
            "package.json",
        ),
        (
            "github.com/gin-gonic/gin",
            "v1.9.1",
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            "go.mod",
        ),
        (
            "golang.org/x/text",
            "v0.14.0",
            "pkg:golang/golang.org/x/text@v0.14.0",
            "go.mod",
        ),
        (
            "org.springframework:spring-core",
            "6.1.4",
            "pkg:maven/org.springframework/spring-core@6.1.4",
            "pom.xml",
        ),
        (
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "pom.xml",
        ),
        (
            "Newtonsoft.Json",
            "13.0.1",
            "pkg:nuget/Newtonsoft.Json@13.0.1",
            "packages.lock.json",
        ),
        ("Serilog", "3.1.1", "pkg:nuget/Serilog@3.1.1", "App.csproj"),
        (
            "actionpack",
            "7.0.4",
            "pkg:gem/actionpack@7.0.4",
            "Gemfile.lock",
        ),
        (
            "nokogiri",
            "1.16.5",
            "pkg:gem/nokogiri@1.16.5",
            "Gemfile.lock",
        ),
        (
            "monolog/monolog",
            "3.5.0",
            "pkg:composer/monolog/monolog@3.5.0",
            "composer.lock",
        ),
        (
            "guzzlehttp/guzzle",
            "7.8.1",
            "pkg:composer/guzzlehttp/guzzle@7.8.1",
            "composer.lock",
        ),
        (
            "phpunit/phpunit",
            "10.5.20",
            "pkg:composer/phpunit/phpunit@10.5.20",
            "composer.lock",
        ),
    ] {
        let component = find(&sbom, name);
        assert_eq!(component["version"], version, "{name}");
        assert_eq!(component["purl"], purl, "{name}");
        assert_eq!(manifest_of(component), manifest, "{name}");
    }
}

#[test]
fn default_scan_does_not_read_the_ecosystem_manifests() {
    let project = fixture();
    let cwd = tempfile::tempdir().unwrap();
    let out = kalascan(
        cwd.path(),
        &["scan", project.path().to_str().unwrap(), "--format", "json"],
    );
    let result = stdout_json(&out);
    assert_eq!(result["status"], "completed");
    assert_eq!(
        result["rule_matches"],
        serde_json::json!([]),
        "default scan must not gain findings from the new manifests: {:?}",
        result["rule_matches"]
    );
    assert!(
        result["warnings"].as_array().is_none_or(Vec::is_empty),
        "no OSV pass runs by default: {:?}",
        result["warnings"]
    );
}

struct Server {
    child: Child,
    base: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_server(cwd: &Path) -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd)
        .env_remove("KALASCAN_HOME")
        .env_remove("KALASCAN_TOKEN")
        .env_remove("KALASCAN_ALLOW_PRIVATE_TARGETS")
        .env("RUST_LOG", "off")
        .stderr(std::fs::File::create(cwd.join("server.log")).unwrap())
        .args(["serve", "--addr", &format!("127.0.0.1:{port}")])
        .spawn()
        .unwrap();
    let server = Server {
        child,
        base: format!("http://127.0.0.1:{port}"),
    };
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if client
            .get(format!("{}/healthz", server.base))
            .send()
            .await
            .is_ok()
        {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let log = std::fs::read_to_string(cwd.join("server.log")).unwrap_or_default();
    panic!("server did not come up on {}: {log}", server.base);
}

#[tokio::test]
async fn api_sbom_includes_the_ecosystem_manifests() {
    let server_dir = tempfile::tempdir().unwrap();
    let project = server_dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    write(
        &project,
        "go.mod",
        "module example.com/app\nrequire github.com/gin-gonic/gin v1.9.1\n",
    );
    write(
        &project,
        "composer.lock",
        r#"{"packages":[{"name":"monolog/monolog","version":"v3.5.0"}]}"#,
    );
    let server = start_server(server_dir.path()).await;
    let response = reqwest::Client::new()
        .get(format!("{}/api/sbom", server.base))
        .query(&[("path", project.to_str().unwrap())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let sbom: Value = response.json().await.unwrap();
    find(&sbom, "github.com/gin-gonic/gin");
    let monolog = find(&sbom, "monolog/monolog");
    assert_eq!(monolog["version"], "3.5.0");
    assert_eq!(monolog["purl"], "pkg:composer/monolog/monolog@3.5.0");
}
