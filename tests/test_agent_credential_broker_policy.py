"""Unit tests for agent-credential-broker-policy."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_credential_broker_policy import (
    BrokerBinding,
    BrokerRequest,
    CredentialBrokerError,
    audit_broker_bundle,
    issue_opaque_handle,
    scan_context_for_secrets,
    verify_opaque_handle,
)
from agent_credential_broker_policy.cli import main as cli_main


class TestAgentCredentialBrokerPolicy(unittest.TestCase):
    def test_valid_opaque_handle_and_destination_approved(self) -> None:
        key = "super-secret-broker-key"
        hnd = issue_opaque_handle("slack_bot", key, now_ts=1000, ttl_seconds=300)
        ok, hid, _ = verify_opaque_handle(hnd.token, key, now_ts=1100)
        self.assertTrue(ok)
        self.assertEqual(hid, "slack_bot")

        binding = BrokerBinding(
            handle_id="slack_bot",
            allowed_hosts=("slack.com", "*.slack.com"),
            allowed_methods=("POST",),
            allowed_path_prefixes=("/api/chat.postMessage",),
            expires_at=hnd.expires_at,
        )
        req = BrokerRequest(
            handle_id="slack_bot",
            handle_token=hnd.token,
            url="https://api.slack.com/api/chat.postMessage",
            method="POST",
        )
        report = audit_broker_bundle(binding, req, context_text=f"Using {hnd.token}", master_key=key, now_ts=1100)
        self.assertTrue(report.approved)
        self.assertEqual(report.risk_score, 0)

    def test_detects_raw_secrets_in_agent_context(self) -> None:
        text = (
            "AWS=AKIAIOSFODNN7EXAMPLE "
            "GH=ghp_1234567890abcdefghijklmnopqrstuvwx "
            "JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"
        )
        findings = scan_context_for_secrets(text)
        locs = {f.location for f in findings}
        self.assertIn("AWS_ACCESS_KEY", locs)
        self.assertIn("GITHUB_TOKEN", locs)
        self.assertIn("JWT_TOKEN", locs)

    def test_blocks_ssrf_host_replay_and_method_escalation(self) -> None:
        binding = BrokerBinding(
            handle_id="stripe_ro",
            allowed_hosts=("api.stripe.com",),
            allowed_methods=("GET",),
            allowed_path_prefixes=("/v1/charges",),
        )
        req = BrokerRequest(
            handle_id="stripe_ro",
            url="https://attacker.evil/v1/refunds",
            method="DELETE",
        )
        report = audit_broker_bundle(binding, req)
        self.assertFalse(report.approved)
        codes = {f.code for f in report.findings}
        self.assertIn("DISALLOWED_UPSTREAM_HOST", codes)
        self.assertIn("DISALLOWED_HTTP_METHOD", codes)
        self.assertIn("DISALLOWED_PATH_PREFIX", codes)

    def test_expired_handle_and_tampered_signature_rejected(self) -> None:
        key = "master-key-1234"
        hnd = issue_opaque_handle("gh_ro", key, now_ts=100, ttl_seconds=50)
        ok_exp, _, _ = verify_opaque_handle(hnd.token, key, now_ts=200)
        self.assertFalse(ok_exp)
        tampered = hnd.token[:-4] + "ffff"
        ok_sig, _, _ = verify_opaque_handle(tampered, key, now_ts=110)
        self.assertFalse(ok_sig)

    def test_blocks_header_override_and_crlf_injection(self) -> None:
        binding = BrokerBinding(handle_id="svc", allowed_hosts=("api.example.com",))
        req = BrokerRequest(
            handle_id="svc",
            url="https://api.example.com/v1/data",
            headers={"Host": "internal.corp", "X-Custom": "ok\r\nX-Admin: true"},
        )
        report = audit_broker_bundle(binding, req)
        codes = {f.code for f in report.findings}
        self.assertIn("FORBIDDEN_HEADER_OVERRIDE", codes)
        self.assertIn("CRLF_HEADER_INJECTION", codes)

    def test_invalid_inputs_raise_broker_error(self) -> None:
        with self.assertRaises(CredentialBrokerError):
            issue_opaque_handle("INVALID SPACE", "short", now_ts=0)

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--demo"])
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["results"][0]["report"]["approved"])
        self.assertFalse(out["results"][1]["report"]["approved"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bundle.json"
            p.write_text(
                json.dumps(
                    {
                        "binding": {
                            "handle_id": "docs_ro",
                            "allowed_hosts": ["docs.example.com"],
                            "allowed_methods": ["GET"],
                            "allowed_path_prefixes": ["/v1/"],
                        },
                        "request": {
                            "handle_id": "docs_ro",
                            "url": "https://docs.example.com/v1/items",
                            "method": "GET",
                        },
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = cli_main(["--input", str(p)])
            self.assertEqual(code2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["approved"])
