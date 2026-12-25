"""Redaction of secrets before arguments and results reach the audit log."""

from __future__ import annotations

from kalascan_gateway.redact import (
    MASK,
    redact_arguments,
    redact_text,
    redact_value,
    summarize_result,
)

# Deliberately low-entropy stand-ins assembled at runtime: no literal token or
# private-key header a secret scanner would take for a real credential.
GITHUB_TOKEN = "ghp_" + "a" * 36
FINE_GRAINED = "github_pat_" + "a" * 30
AWS_KEY = "AKIA" + "A" * 16
OPENAI_KEY = "sk-proj-" + "a" * 24
SLACK_TOKEN = "xoxb-" + "a" * 24
GOOGLE_KEY = "AIza" + "a" * 35
GITLAB_TOKEN = "glpat-" + "a" * 20
JWT = "eyJ" + "a" * 10 + "." + "eyJ" + "a" * 10 + "." + "a" * 20
PEM = (
    "-----BEGIN "
    + "RSA PRIVATE KEY-----\n"
    + "MIIEowIBAAKCAQEA1234\n"
    + "-----END "
    + "RSA PRIVATE KEY-----"
)


def test_sensitive_keys_are_masked_recursively() -> None:
    args = {
        "note": "visible text",
        "password": "hunter2",
        "apiKey": "abc",
        "nested": {"access_token": "tok", "label": "keep"},
        "items": [{"secret": "s", "name": "n"}],
    }
    original = repr(args)
    redacted = redact_value(args)
    assert repr(args) == original  # the input is not mutated
    assert redacted["note"] == "visible text"
    assert redacted["password"] == MASK
    assert redacted["apiKey"] == MASK
    assert redacted["nested"] == {"access_token": MASK, "label": "keep"}
    assert redacted["items"] == [{"secret": MASK, "name": "n"}]


def test_secret_containers_mask_every_value() -> None:
    redacted = redact_value(
        {
            "env": {"PATH": "/usr/bin", "FLARE_MCP_TIER": "execute"},
            "headers": {"X-Trace": "abc", "Authorization": "Bearer xyz"},
            "cookies": {"session": "s"},
            "nested": {"credentials": {"user": "u", "pass": "p"}},
        }
    )
    assert redacted["env"] == {"PATH": MASK, "FLARE_MCP_TIER": MASK}
    assert redacted["headers"] == {"X-Trace": MASK, "Authorization": MASK}
    assert redacted["cookies"] == {"session": MASK}
    assert redacted["nested"]["credentials"] == {"user": MASK, "pass": MASK}


def test_free_text_token_patterns_are_masked() -> None:
    samples = {
        "github": GITHUB_TOKEN,
        "github_pat": FINE_GRAINED,
        "aws": AWS_KEY,
        "openai": OPENAI_KEY,
        "slack": SLACK_TOKEN,
        "google": GOOGLE_KEY,
        "gitlab": GITLAB_TOKEN,
        "jwt": JWT,
    }
    for label, secret in samples.items():
        redacted = redact_text(f"value is {secret} here")
        assert secret not in redacted, label
        assert MASK in redacted, label


def test_private_key_url_credentials_bearer_and_key_value_are_masked() -> None:
    pem = redact_text(f"key:\n{PEM}\nend")
    assert "BEGIN RSA PRIVATE KEY" not in pem
    assert "MIIEowIBAAKCAQEA1234" not in pem
    assert "[REDACTED_PRIVATE_KEY]" in pem

    url = redact_text("clone https://alice:supersecret@example.com/repo.git")
    assert "supersecret" not in url
    assert "alice" not in url
    assert "https://[REDACTED]@example.com/repo.git" in url

    bearer = redact_text("Authorization: Bearer abcdef1234567890")
    assert "abcdef1234567890" not in bearer
    assert MASK in bearer

    kv = redact_text('password="hunter2" token: abc123 api_key=xyz789')
    for secret in ("hunter2", "abc123", "xyz789"):
        assert secret not in kv
    assert kv.count(MASK) >= 3

    # Assembled at runtime: the raw source should not look like a CLI secret to
    # a secret scanner, while the string handed to the redactor still is one.
    dash = "-" * 2
    flags = redact_text(
        "tool "
        + dash
        + "token "
        + "abc"
        + "123 "
        + dash
        + "password "
        + "hunter"
        + "2 "
        + dash
        + "api-key="
        + "xyz"
    )
    for secret in ("abc123", "hunter2", "xyz"):
        assert secret not in flags


def test_redaction_keeps_ordinary_text() -> None:
    text = "Return the SHA-256 hashes for a file on the analysis VM and describe the output."
    assert redact_text(text) == text
    assert redact_value({"text": text, "count": 3, "ok": True}) == {
        "text": text,
        "count": 3,
        "ok": True,
    }


def test_redact_arguments_truncates_after_redaction() -> None:
    args = {"note": "x" * 500, "password": "hunter2", "token": GITHUB_TOKEN}
    redacted, truncated = redact_arguments(args, 120)
    assert truncated is True
    assert redacted["_truncated"] is True
    assert redacted["redacted_bytes"] > 120
    assert len(redacted["preview"]) <= 120
    assert "hunter2" not in redacted["preview"]
    assert GITHUB_TOKEN not in redacted["preview"]

    small, truncated = redact_arguments({"password": "p", "note": "ok"}, 500)
    assert truncated is False
    assert small == {"password": MASK, "note": "ok"}


def test_summarize_result_redacts_and_truncates() -> None:
    result = {
        "content": [
            {"type": "text", "text": f"token {GITHUB_TOKEN} and password=hunter2 " + "y" * 200}
        ],
        "isError": False,
    }
    summary = summarize_result(result, 80)
    assert summary["is_error"] is False
    assert summary["content_blocks"] == 1
    assert summary["text_chars"] > 200
    assert GITHUB_TOKEN not in summary["preview"]
    assert "hunter2" not in summary["preview"]
    assert summary["preview"].endswith("...[truncated]")
    assert len(summary["preview"]) <= 80 + len("...[truncated]")

    error = summarize_result({"content": [{"type": "text", "text": "boom"}], "isError": True}, 50)
    assert error["is_error"] is True
    assert error["preview"] == "boom"
