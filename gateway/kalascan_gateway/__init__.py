"""KalaScan runtime MCP gateway.

A stdio proxy that sits between an MCP client (the AI agent) and an MCP
server: every ``tools/list`` descriptor and ``tools/call`` argument/result
goes through it. It applies an allow/deny/approval policy, asks a human
operator out of band before risky tools run, writes a redacted JSONL audit
log and flags prompt-injection patterns.

The package is a prototype (see ``gateway/README.md``); the static scanner
in the rest of KalaScan is a separate, Rust component.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
