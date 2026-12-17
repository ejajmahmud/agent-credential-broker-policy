"""Core policy engine for zero-secret-in-context agent credential brokering."""
import hashlib
import hmac
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{12,}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("BEARER_LITERAL", re.compile(r"Authorization\s*:\s*Bearer\s+(?!hnd_)[A-Za-z0-9._\-+/=]{16,}", re.I)),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
HANDLE_RE = re.compile(r"^hnd_([a-z0-9_-]{3,40})_(\d+)_([0-9a-f]{24})$")
HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")
SEVERITY_WEIGHTS: Dict[str, int] = {"critical": 45, "high": 25, "medium": 10, "low": 3}


class CredentialBrokerError(ValueError):
    """Raised when broker handle or policy inputs are malformed."""


@dataclass(frozen=True)
class OpaqueHandle:
    """HMAC-bound opaque credential handle exposed to an agent instead of raw secrets."""

    handle_id: str
    expires_at: int
    token: str


@dataclass(frozen=True)
class BrokerBinding:
    """Least-privilege upstream destination policy bound to an opaque handle."""

    handle_id: str
    allowed_hosts: Tuple[str, ...]
    allowed_methods: Tuple[str, ...] = ("GET",)
    allowed_path_prefixes: Tuple[str, ...] = ("/",)
    expires_at: int = 0
    max_uses: int = 100
    used_count: int = 0
    require_https: bool = True
    forbidden_headers: Tuple[str, ...] = ("x-forwarded-host", "host", "proxy-authorization")


@dataclass(frozen=True)
class BrokerRequest:
    """Outbound HTTP request submitted by an agent to the credential broker proxy."""

    handle_id: str
    url: str
    method: str = "GET"
    headers: Dict[str, str] = field(default_factory=dict)
    handle_token: Optional[str] = None


@dataclass(frozen=True)
class BrokerFinding:
    """Audit finding from secret scanning or broker authorization."""

    code: str
    severity: str
    location: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
        }


@dataclass(frozen=True)
class BrokerAuditReport:
    """Authorization decision and secret-isolation audit report."""

    approved: bool
    handle_id: str
    risk_score: int
    findings: Tuple[BrokerFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "approved": self.approved,
            "handle_id": self.handle_id,
            "risk_score": self.risk_score,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def issue_opaque_handle(
    handle_id: str,
    master_key: str,
    now_ts: int,
    ttl_seconds: int = 900,
) -> OpaqueHandle:
    """Mint an HMAC-authenticated opaque credential handle for agent context."""
    clean_id = handle_id.strip().lower()
    if not re.match(r"^[a-z0-9_-]{3,40}$", clean_id):
        raise CredentialBrokerError("handle_id must match ^[a-z0-9_-]{3,40}$")
    if not master_key or len(master_key) < 8:
        raise CredentialBrokerError("master_key must be at least 8 characters")
    if ttl_seconds <= 0:
        raise CredentialBrokerError("ttl_seconds must be positive")

    expires_at = int(now_ts) + int(ttl_seconds)
    msg = f"{clean_id}:{expires_at}".encode("utf-8")
    sig = hmac.new(master_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
    token = f"hnd_{clean_id}_{expires_at}_{sig}"
    return OpaqueHandle(handle_id=clean_id, expires_at=expires_at, token=token)


def verify_opaque_handle(token: str, master_key: str, now_ts: int) -> Tuple[bool, str, str]:
    """Verify opaque handle HMAC signature and expiration timestamp."""
    m = HANDLE_RE.match(token.strip())
    if not m:
        return False, "", "Malformed opaque handle format"
    handle_id, exp_str, sig = m.group(1), m.group(2), m.group(3)
    expires_at = int(exp_str)
    msg = f"{handle_id}:{expires_at}".encode("utf-8")
    expected_sig = hmac.new(master_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(sig, expected_sig):
        return False, handle_id, "Opaque handle signature mismatch"
    if now_ts > expires_at:
        return False, handle_id, f"Opaque handle expired at {expires_at}"
    return True, handle_id, "ok"


def scan_context_for_secrets(text: str, check_entropy: bool = True) -> List[BrokerFinding]:
    """Scan agent prompts, tool outputs, or headers for raw secret leakage."""
    if not text:
        return []
    findings: List[BrokerFinding] = []
    seen_spans: List[Tuple[int, int]] = []

    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            seen_spans.append(match.span())
            findings.append(
                BrokerFinding(
                    "RAW_SECRET_IN_CONTEXT",
                    "critical",
                    label,
                    f"Detected raw {label} material inside agent-visible context",
                )
            )

    if check_entropy:
        for match in HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
            cand = match.group(0)
            if cand.startswith("hnd_"):
                continue
            if any(s <= match.start() and match.end() <= e for s, e in seen_spans):
                continue
            if len(cand) >= 32 and _shannon_entropy(cand) >= 4.2:
                # Ignore typical lowercase snake_case or hyphenated words
                if any(c.isdigit() for c in cand) and any(c.isupper() for c in cand):
                    findings.append(
                        BrokerFinding(
                            "HIGH_ENTROPY_SECRET_CANDIDATE",
                            "high",
                            "context",
                            "Detected high-entropy token-like string in agent-visible context",
                        )
                    )
    return findings


def _host_matches(host: str, allowed_patterns: Sequence[str]) -> bool:
    host_l = host.lower().rstrip(".")
    for pat in allowed_patterns:
        pat_l = pat.strip().lower().rstrip(".")
        if not pat_l:
            continue
        if pat_l.startswith("*."):
            suffix = pat_l[1:]
            if host_l.endswith(suffix) and len(host_l) > len(suffix):
                return True
        elif host_l == pat_l:
            return True
    return False


def audit_broker_bundle(
    binding: BrokerBinding,
    request: BrokerRequest,
    context_text: str = "",
    master_key: Optional[str] = None,
    now_ts: int = 0,
) -> BrokerAuditReport:
    """Validate zero-secret isolation, handle validity, and destination binding for a broker call."""
    if not isinstance(binding, BrokerBinding) or not isinstance(request, BrokerRequest):
        raise CredentialBrokerError("binding and request must be BrokerBinding and BrokerRequest instances")

    findings: List[BrokerFinding] = []
    findings.extend(scan_context_for_secrets(context_text))

    if request.handle_id != binding.handle_id:
        findings.append(
            BrokerFinding(
                "HANDLE_BINDING_MISMATCH",
                "critical",
                "handle_id",
                f"Request handle '{request.handle_id}' does not match binding '{binding.handle_id}'",
            )
        )

    if request.handle_token is not None:
        if not master_key:
            raise CredentialBrokerError("master_key is required when request.handle_token is provided")
        ok, tok_id, reason = verify_opaque_handle(request.handle_token, master_key, now_ts)
        if not ok or tok_id != binding.handle_id:
            findings.append(
                BrokerFinding(
                    "INVALID_OPAQUE_HANDLE",
                    "critical",
                    "handle_token",
                    reason if not ok else "Handle token ID mismatch",
                )
            )

    if binding.expires_at and now_ts > binding.expires_at:
        findings.append(
            BrokerFinding(
                "BINDING_EXPIRED",
                "critical",
                "expires_at",
                f"Broker binding expired at {binding.expires_at}",
            )
        )

    if binding.used_count >= binding.max_uses:
        findings.append(
            BrokerFinding(
                "HANDLE_QUOTA_EXHAUSTED",
                "high",
                "max_uses",
                f"Handle usage {binding.used_count} reached max_uses={binding.max_uses}",
            )
        )

    parsed = urlparse(request.url)
    host = (parsed.hostname or "").lower()
    if binding.require_https and parsed.scheme != "https":
        findings.append(
            BrokerFinding("INSECURE_UPSTREAM_SCHEME", "critical", "url", "Brokered credentials require HTTPS scheme")
        )
    if parsed.username or parsed.password:
        findings.append(
            BrokerFinding("URL_USERINFO_FORBIDDEN", "critical", "url", "URL must not embed userinfo credentials")
        )
    if not host or not _host_matches(host, binding.allowed_hosts):
        findings.append(
            BrokerFinding(
                "DISALLOWED_UPSTREAM_HOST",
                "critical",
                "url",
                f"Target host '{host}' is outside allowed_hosts={list(binding.allowed_hosts)}",
            )
        )

    method = request.method.upper().strip()
    allowed_methods = {m.upper() for m in binding.allowed_methods}
    if method not in allowed_methods:
        findings.append(
            BrokerFinding(
                "DISALLOWED_HTTP_METHOD",
                "high",
                "method",
                f"HTTP method '{method}' not in {sorted(allowed_methods)}",
            )
        )

    path = parsed.path or "/"
    if ".." in path.split("/"):
        findings.append(
            BrokerFinding("PATH_TRAVERSAL_IN_URL", "critical", "url", "URL path contains '..' traversal segments")
        )
    elif binding.allowed_path_prefixes and not any(path.startswith(p) for p in binding.allowed_path_prefixes):
        findings.append(
            BrokerFinding(
                "DISALLOWED_PATH_PREFIX",
                "high",
                "url",
                f"Path '{path}' does not match allowed_path_prefixes={list(binding.allowed_path_prefixes)}",
            )
        )

    forbidden = {h.lower() for h in binding.forbidden_headers}
    for k, v in request.headers.items():
        if k.lower() in forbidden:
            findings.append(
                BrokerFinding(
                    "FORBIDDEN_HEADER_OVERRIDE",
                    "critical",
                    f"headers.{k}",
                    f"Agent attempted to supply restricted header '{k}'",
                )
            )
        if "\r" in str(v) or "\n" in str(v):
            findings.append(
                BrokerFinding(
                    "CRLF_HEADER_INJECTION",
                    "critical",
                    f"headers.{k}",
                    "Header value contains CR/LF characters",
                )
            )
        findings.extend(scan_context_for_secrets(f"{k}: {v}", check_entropy=False))

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings))
    approved = not any(f.severity in ("critical", "high") for f in findings)
    return BrokerAuditReport(
        approved=approved,
        handle_id=binding.handle_id,
        risk_score=risk_score,
        findings=tuple(findings),
    )
