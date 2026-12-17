"""Agent Credential Broker Policy: enforces zero-secret-in-context opaque proxy handles."""
from .core import (
    BrokerAuditReport,
    BrokerBinding,
    BrokerFinding,
    BrokerRequest,
    CredentialBrokerError,
    OpaqueHandle,
    audit_broker_bundle,
    issue_opaque_handle,
    scan_context_for_secrets,
    verify_opaque_handle,
)

__version__ = "0.1.0"
__all__ = [
    "BrokerAuditReport",
    "BrokerBinding",
    "BrokerFinding",
    "BrokerRequest",
    "CredentialBrokerError",
    "OpaqueHandle",
    "audit_broker_bundle",
    "issue_opaque_handle",
    "scan_context_for_secrets",
    "verify_opaque_handle",
]
