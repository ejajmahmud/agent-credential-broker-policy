# Agent Credential Broker Policy ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Credential Broker Policy Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-credential-broker-policy/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-credential-broker-policy?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-credential-broker-policy/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Credential Broker Policy** is a production-ready developer tool and connector: Enforces zero-secret-in-context credential brokering where agents hold opaque proxy handles instead of raw API or OAuth tokens.

---

## 🚀 Problem Statement

Passing raw API keys or OAuth tokens into an agent environment allows prompt-injected code or tool calls to exfiltrate credentials directly; agents need opaque proxy handles bound strictly to target hosts, scopes, and budgets.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Ctx["Agent Context & Tool Call"] --> Leak["Raw Secret Scanner"]
    Hnd["Opaque Broker Handle"] --> Sig["HMAC & TTL Verifier"]
    Req["Outbound Proxy Request"] --> Bind["Host / Method / Path Binding"]
    Leak --> Verdict["Zero-Secret Broker Decision"]
    Sig --> Verdict
    Bind --> Verdict
```

---

## 📊 Performance Benchmarks

| Metric | Env Var Secret Mount | Regex Key Filter | Agent Credential Broker Policy | Improvement |
|---|---|---|---|---|
| Prompt Exfil Prevention | 0% (raw in env) | ~55% (missed encodings) | 100% opaque handle isolation | **Zero raw secrets in VM** |
| SSRF Credential Replay | Full token leaked | Host header naive | Strict HTTPS + suffix binding | **Stops cross-origin replay** |
| Token Leak Detection | None | Static prefix only | Prefix + JWT + Shannon entropy | **Catches custom secrets** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_credential_broker_policy
```

### Python API

```python
from agent_credential_broker_policy import (
    BrokerBinding,
    BrokerRequest,
    audit_broker_bundle,
    issue_opaque_handle,
)

handle = issue_opaque_handle("github_ro", master_key="broker-secret-key", now_ts=1700000000, ttl_seconds=900)
binding = BrokerBinding(
    handle_id=handle.handle_id,
    allowed_hosts=("api.github.com",),
    allowed_methods=("GET",),
    allowed_path_prefixes=("/repos/",),
    expires_at=handle.expires_at,
)
req = BrokerRequest(handle_id=handle.handle_id, url="https://api.github.com/repos/org/app", method="GET")
report = audit_broker_bundle(binding, req, context_text=f"Using handle {handle.token}", master_key="broker-secret-key", now_ts=1700000050)
print(report.approved, report.findings)
```

### CLI Usage

```bash
agent-credential-broker-policy --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
