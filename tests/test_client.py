"""Unit tests for ring0-sdk against a local http.server mock of the Control Plane API."""

from __future__ import annotations

import base64
import gc
import json
import pathlib
import socket
import sys
import threading
import typing
import unittest
import urllib.parse
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest import mock

# Ensure package root is importable without requiring `pip install -e`
PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

import ring0_sdk.client as _client_mod  # noqa: E402
from ring0_sdk import (  # noqa: E402
    DEFAULT_API_URL,
    DEFAULT_EDGE_URL,
    ApprovalRule,
    AuthorityDeliveryRecord,
    AuthorityFactExtractor,
    AuthorityFieldBinding,
    AuthorityFixtureGrant,
    AuthorityGrantView,
    AuthorityOperationSpec,
    AuthorityPinnedProcedure,
    AuthoritySourceView,
    AuthorityTransitionRecord,
    BudgetRule,
    CompiledAuthorityOperationPreview,
    ConsoleOverview,
    CreateCheckpointResult,
    CredentialRule,
    DebugArtifact,
    DebugForkResult,
    DisconnectVlanTailscaleResult,
    DlpStatus,
    DoomLoopGuard,
    DoomLoopStatus,
    DsseEnvelope,
    EgressCassetteDetail,
    EgressCassetteSummary,
    EgressDlpPolicy,
    EgressVcrPolicy,
    EvalRunRecord,
    EvalTaskInput,
    ExecResult,
    FlushVcrResult,
    FreezeDebugResult,
    GetAuthorityGrantResult,
    GetAuthoritySourceResult,
    GetProcedureResult,
    GetTemplateResult,
    GitPushRule,
    KafkaProxyRule,
    ListCheckpointsResult,
    ListTemplatesResult,
    LlmModelUsage,
    MintAuthorityEventResult,
    MongoProxyRule,
    MySqlProxyRule,
    NetworkPolicy,
    OfficialTemplateView,
    PostgresProxyRule,
    ProcedureAuthorityConfig,
    ProcedureCapability,
    ProcedureFixture,
    ProcedureHttpMock,
    ProcedureInvocationAuthority,
    ProcedureInvocationRecord,
    ProcedurePinnedTest,
    ProcedurePolicy,
    ProcedureRecord,
    ProcedureRevisionRecord,
    ProcedureRevisionResult,
    ProcedureSimulationReport,
    ProcedureSingleSimResult,
    ReceiptDebugArtifact,
    ReceiptEgressTraceEntry,
    ReceiptProcedureMetadata,
    ReconcileAuthorityGrantResult,
    RedisProxyRule,
    ResetDoomLoopResult,
    RevokeAuthorityGrantResult,
    RewindResult,
    Ring0Client,
    Ring0Error,
    SandboxCheckpoint,
    SaveProcedureTestCaseResult,
    ScreenshotResult,
    SimulateProcedureResult,
    SlackApprovalsResult,
    SshProxyRule,
    StackServiceSpec,
    SubmitProcedureResult,
    TemplateRecord,
    TestAuthorityExtractResult,
    TestSlackApprovalsResult,
    VcrEntry,
    VcrStatus,
    VlanTailscaleResult,
    VolumeMountSpec,
)

VALID_KEY = "ring0_py_test_key"
PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
WEBP_BYTES = b"RIFF\x10\x00\x00\x00WEBPVP8 "


def _sample_sandbox(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "sbx-py12345678",
        "name": "py-agent",
        "size": "default",
        "region": "us-east",
        "state": "running",
        "nested_kvm": False,
        "generation": 1,
        "node_id": "node-us-east-1",
        "guest_ip": "198.51.100.10",
        "ssh_command": "ring0 ssh sbx-py12345678",
        "preview_base_url": "https://on.ring0.run/s/sbx-py12345678",
        "idle_hibernate_secs": 0,
        "hard_ttl_secs": 86400,
        "last_state_change_unix": 1700000000,
        "created_at": "2026-01-01T00:00:00Z",
    }
    base.update(overrides)
    return base


class _MockRing0Server(ThreadingHTTPServer):
    def __init__(self) -> None:
        self.recorded: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _MockRing0Handler)


class _MockRing0Handler(BaseHTTPRequestHandler):
    server: _MockRing0Server  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b""
        body_json = json.loads(raw_body.decode("utf-8")) if raw_body else None

        self.server.recorded.append(
            {
                "method": method,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body_json,
            }
        )

        parsed = urllib.parse.urlparse(self.path)
        pathname = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if method == "GET" and pathname == "/api/v1/health":
            return self._send_json(200, {"status": "ok", "service": "ring0-api", "version": "0.1.0"})

        if method == "GET" and pathname == "/api/v1/billing/plans":
            return self._send_json(
                200,
                {
                    "current_plan": "indie",
                    "plans": [
                        {
                            "id": "indie",
                            "name": "Indie",
                            "monthly_price_usd": 20,
                            "included_credits_usd": 20,
                            "credits_recurring": True,
                            "max_concurrent_sandboxes": 16,
                            "max_stored_sandboxes": 50,
                            "max_active_vcpus": 16,
                            "max_active_ram_mib": 32768,
                            "max_size": "large",
                            "allow_xlarge": False,
                            "allowed_sizes": ["micro", "small", "default", "large"],
                            "max_manual_snapshots": 15,
                            "max_snapshot_storage_mib": 61440,
                            "max_volumes": 3,
                            "max_volume_size_gib": 60,
                            "max_volume_total_gib": 60,
                            "max_rewind_checkpoints": 16,
                            "max_forensic_storage_mib": 51200,
                            "max_debug_artifacts": 10,
                            "max_debug_artifact_ttl_hours": 72,
                            "max_vcr_cassettes": 250,
                            "max_vcr_storage_mib": 2048,
                            "max_custom_templates": 10,
                            "max_custom_warm_pool_vms": 1,
                            "max_sleeping_storage_mib": 512000,
                            "audit_retention_days": 30,
                            "idle_cleanup_days": None,
                            "shared_slack_support": False,
                        }
                    ],
                },
            )

        if self.headers.get("Authorization") != f"Bearer {VALID_KEY}":
            return self._send_json(
                401,
                {
                    "error": "unauthorized",
                    "message": "missing or invalid Authorization: Bearer token",
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes":
            if body_json and body_json.get("name") == "broke":
                return self._send_json(
                    402,
                    {"error": "insufficient_credits", "message": "credit balance exhausted"},
                )
            return self._send_json(
                201,
                _sample_sandbox(
                    name=(body_json or {}).get("name", "py-agent"),
                    size=(body_json or {}).get("size", "default"),
                    nested_kvm=bool((body_json or {}).get("nested_kvm", False)),
                ),
            )

        if method == "GET" and pathname == "/api/v1/sandboxes":
            return self._send_json(200, [_sample_sandbox()])

        if method == "GET" and pathname == "/api/v1/sandboxes/missing":
            return self._send_json(404, {"error": "not_found", "message": "sandbox 'missing' not found"})

        if method == "GET" and pathname == "/api/v1/sandboxes/sbx-1":
            return self._send_json(200, _sample_sandbox(id="sbx-1"))

        if method == "PATCH" and pathname == "/api/v1/sandboxes/sbx-1":
            return self._send_json(
                200,
                _sample_sandbox(
                    id="sbx-1",
                    name=(body_json or {}).get("name", "py-agent"),
                    idle_hibernate_secs=(body_json or {}).get("idle_hibernate_secs", 0),
                    hard_ttl_secs=(body_json or {}).get("hard_ttl_secs", 86400),
                ),
            )

        if method == "PATCH" and pathname == "/api/v1/sandboxes/sbx-1/resize":
            new_size = (body_json or {}).get("size", "small")
            return self._send_json(
                200,
                {
                    "sandbox": _sample_sandbox(id="sbx-1", size=new_size),
                    "previous_size": "micro",
                    "size": new_size,
                    "vcpus": 2,
                    "memory_mib": 4096,
                    "disk_gib": 50,
                    "resized_live": True,
                    "restarted": False,
                    "disk_expanded": True,
                    "detail": "Resized microVM in place without restart.",
                },
            )

        if method == "DELETE" and pathname == "/api/v1/sandboxes/sbx-1":
            self.send_response(204)
            self.end_headers()
            return

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/hibernate":
            return self._send_json(
                200,
                {
                    "sandbox": _sample_sandbox(id="sbx-1", state="hibernated"),
                    "snapshot_id": "snap-hib-py",
                    "snapshot_ms": 380,
                    "local_nvme_mib": 290,
                    "r2_zstd_mib": 120 if (body_json or {}).get("upload_to_r2") else 0,
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/wake":
            return self._send_json(
                200,
                {
                    "sandbox": _sample_sandbox(id="sbx-1", state="running", generation=2),
                    "wake_ms": 344,
                    "generation": 2,
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/fork":
            return self._send_json(
                201,
                _sample_sandbox(
                    id="sbx-fork-py",
                    name=(body_json or {}).get("name", "forked"),
                    generation=2,
                ),
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/stop":
            return self._send_json(
                200,
                {
                    "sandbox": _sample_sandbox(id="sbx-1", state="stopped"),
                    "snapshot_id": "snap-final-py" if (body_json or {}).get("take_final_snapshot") else "",
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/commands":
            return self._send_json(
                200,
                {
                    "exit_code": 0,
                    "stdout": f"ran: {body_json['cmd']}\n",
                    "stderr": "",
                    "duration_ms": 11,
                    "truncated": False,
                    "timed_out": False,
                },
            )

        if method == "GET" and pathname == "/api/v1/sandboxes/sbx-1/files":
            fpath = qs["path"][0]
            content = f"data:{fpath}".encode("utf-8")
            if "application/octet-stream" in (self.headers.get("Accept") or ""):
                return self._send_bytes(200, "application/octet-stream", content)
            return self._send_json(
                200,
                {
                    "path": fpath,
                    "mode": 0o644,
                    "size_bytes": len(content),
                    "content_base64": base64.b64encode(content).decode("ascii"),
                    "content_utf8": content.decode("utf-8"),
                },
            )

        if method == "PUT" and pathname == "/api/v1/sandboxes/sbx-1/files":
            if body_json.get("content_base64"):
                n = len(base64.b64decode(body_json["content_base64"]))
            else:
                n = len((body_json.get("content") or "").encode("utf-8"))
            return self._send_json(200, {"path": body_json["path"], "bytes_written": n})

        if method == "PUT" and pathname == "/api/v1/sandboxes/sbx-1/network-policy":
            return self._send_json(200, {"applied": True})

        if method == "GET" and pathname == "/api/v1/sandboxes/sbx-1/approvals":
            return self._send_json(
                200,
                [
                    {
                        "approval_id": "appr-99",
                        "sandbox_id": "sbx-1",
                        "rule_id": "stripe-refund",
                        "method": "POST",
                        "domain": "api.stripe.com",
                        "path": "/v1/refunds",
                        "created_unix": 1700000200,
                    }
                ],
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/approvals/appr-99":
            return self._send_json(
                200,
                {
                    "resolved": True,
                    "approval_id": "appr-99",
                    "approved": bool(body_json["approved"]),
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/desktop":
            return self._send_json(
                200,
                {
                    "sandbox_id": "sbx-1",
                    "websocket_port": 6901,
                    "display": ":1",
                    "viewer_url": "https://on.ring0.run/s/sbx-1/6901",
                },
            )

        if method == "DELETE" and pathname == "/api/v1/sandboxes/sbx-1/desktop":
            return self._send_json(200, {"stopped": True})

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/desktop/screenshot":
            fmt = (body_json or {}).get("format", "png")
            wants_raw = bool((body_json or {}).get("raw")) or "image/" in (self.headers.get("Accept") or "")
            raw_img = WEBP_BYTES if fmt == "webp" else PNG_BYTES
            if wants_raw:
                return self._send_bytes(200, "image/webp" if fmt == "webp" else "image/png", raw_img)
            return self._send_json(
                200,
                {
                    "format": fmt,
                    "duration_ms": 14,
                    "bytes": len(raw_img),
                    "image_base64": base64.b64encode(raw_img).decode("ascii"),
                },
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/desktop/input":
            return self._send_json(200, {"duration_ms": 3})

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/snapshots":
            return self._send_json(
                201,
                {
                    "snapshot_id": "snap-py-1",
                    "sandbox_id": "sbx-1",
                    "label": (body_json or {}).get("label", "snap-auto"),
                    "delta_mib": 4,
                    "uploaded_to_r2": bool((body_json or {}).get("upload_to_r2")),
                    "created_at": "2026-01-01T00:02:00Z",
                },
            )

        if method == "GET" and pathname == "/api/v1/snapshots":
            return self._send_json(
                200,
                [
                    {
                        "snapshot_id": "snap-py-1",
                        "sandbox_id": "sbx-1",
                        "label": "ckpt",
                        "delta_mib": 4,
                        "uploaded_to_r2": True,
                        "created_at": "2026-01-01T00:02:00Z",
                    }
                ],
            )

        if method == "POST" and pathname == "/api/v1/sandboxes/sbx-1/schedules":
            return self._send_json(
                201,
                {
                    "id": "sched-py01",
                    "sandbox_id": "sbx-1",
                    "interval_secs": body_json["interval_secs"],
                    "cmd": body_json["cmd"],
                    "rehibernate_after": body_json.get("rehibernate_after", True),
                    "enabled": True,
                    "created_at": "2026-01-01T00:03:00Z",
                    "last_run_unix": None,
                    "next_run_unix": 1700000300,
                    "last_exit_code": None,
                    "last_output": None,
                    "run_count": 0,
                },
            )

        if method == "GET" and pathname == "/api/v1/sandboxes/sbx-1/schedules":
            return self._send_json(
                200,
                [
                    {
                        "id": "sched-py01",
                        "sandbox_id": "sbx-1",
                        "interval_secs": 300,
                        "cmd": "gt witness patrol",
                        "rehibernate_after": True,
                        "enabled": True,
                        "created_at": "2026-01-01T00:03:00Z",
                        "last_run_unix": None,
                        "next_run_unix": 1700000300,
                        "last_exit_code": None,
                        "last_output": None,
                        "run_count": 0,
                    }
                ],
            )

        if method == "GET" and pathname == "/api/v1/billing/balance":
            return self._send_json(
                200,
                {
                    "plan_tier": "indie",
                    "max_concurrent_sandboxes": 16,
                    "max_stored_sandboxes": 50,
                    "max_active_vcpus": 16,
                    "max_active_ram_mib": 32768,
                    "active_vcpus": 1,
                    "active_ram_mib": 2048,
                    "stored_sandboxes": 2,
                    "forensic_storage_mib": 64,
                    "vcr_storage_mib": 12,
                    "sleeping_storage_mib": 512,
                    "active_debug_artifacts": 1,
                    "vcr_cassettes_count": 3,
                    "starting_credits_usd": 20.0,
                    "spent_usd": 0.018,
                    "settled_spent_usd": 0.018,
                    "accrued_unsettled_usd": 0.0,
                    "remaining_credits_usd": 19.982,
                    "running_sandboxes": 1,
                    "hibernated_sandboxes": 1,
                    "stopped_sandboxes": 0,
                    "current_burn_rate_usd_per_hr": 0.018,
                    "total_running_secs": 3600,
                    "per_sandbox": [],
                    "recent_entries": [],
                },
            )

        if method == "GET" and pathname == "/api/v1/nodes":
            return self._send_json(
                200,
                [
                    {
                        "node_id": "node-us-east-1",
                        "region": "us-east",
                        "total_threads": 128,
                        "allocated_vcpus": 2,
                        "total_ram_mib": 524288,
                        "allocated_ram_mib": 4096,
                        "zfs_free_gib": 3100,
                        "running_sandboxes": 1,
                        "hibernated_sandboxes": 1,
                        "grpc_endpoint": "http://127.0.0.1:50051",
                    }
                ],
            )

        if method == "GET" and pathname in ("/api/v1/console/overview", "/api/v1/account"):
            return self._send_json(
                200,
                {
                    "org": {"id": "org_default", "slug": "org_default", "name": "Default", "plan": "indie"},
                    "counts": {"sandboxes_total": 1, "running": 1, "secrets": 1, "ssh_keys": 1},
                    "billing": {
                        "credits_remaining_usd": 19.982,
                        "current_burn_rate_usd_per_hr": 0.018,
                        "free_tier_weekly_used_secs": 0,
                        "free_tier_weekly_limit_secs": 36000,
                    },
                    "recent_audit_logs": [
                        {
                            "id": "aud-py-1",
                            "org_id": "org_default",
                            "sandbox_id": "sbx-1",
                            "action": "sandbox.updated",
                            "resource_type": "sandbox",
                            "resource_id": "sbx-1",
                            "actor": "key_1",
                            "summary": "Updated sandbox sbx-1",
                            "metadata": {},
                            "created_at": "2026-01-01T00:05:00Z",
                        }
                    ],
                },
            )

        if method == "GET" and pathname == "/api/v1/secrets":
            return self._send_json(
                200,
                [
                    {
                        "id": "sec-py-1",
                        "name": "ANTHROPIC_API_KEY",
                        "description": "Prod key",
                        "allowed_domains": ["api.anthropic.com"],
                        "value_preview": "sk-a...1234",
                        "version": 1,
                        "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:00:00Z",
                    }
                ],
            )

        if method == "POST" and pathname == "/api/v1/secrets":
            return self._send_json(
                201,
                {
                    "id": "sec-py-1",
                    "name": body_json["name"],
                    "description": body_json.get("description", ""),
                    "allowed_domains": body_json.get("allowed_domains", []),
                    "value_preview": "sk-a...1234",
                    "version": 1,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            )

        if method == "GET" and pathname == "/api/v1/secrets/ANTHROPIC_API_KEY":
            return self._send_json(
                200,
                {
                    "id": "sec-py-1",
                    "name": "ANTHROPIC_API_KEY",
                    "description": "Prod key",
                    "allowed_domains": ["api.anthropic.com"],
                    "value_preview": "sk-a...1234",
                    "version": 1,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            )

        if method == "PUT" and pathname == "/api/v1/secrets/ANTHROPIC_API_KEY":
            return self._send_json(
                200,
                {
                    "id": "sec-py-1",
                    "name": "ANTHROPIC_API_KEY",
                    "description": (body_json or {}).get("description", "Rotated"),
                    "allowed_domains": (body_json or {}).get("allowed_domains", ["api.anthropic.com"]),
                    "value_preview": "sk-a...9999",
                    "version": 2,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T01:00:00Z",
                },
            )

        if method == "DELETE" and pathname == "/api/v1/secrets/ANTHROPIC_API_KEY":
            self.send_response(204)
            self.end_headers()
            return

        if method == "GET" and pathname == "/api/v1/approvals":
            return self._send_json(
                200,
                {
                    "approvals": [
                        {
                            "approval_id": "appr-99",
                            "sandbox_id": "sbx-1",
                            "rule_id": "stripe-refund",
                            "method": "POST",
                            "domain": "api.stripe.com",
                            "path": "/v1/refunds",
                            "created_unix": 1700000200,
                        }
                    ]
                },
            )

        if method == "DELETE" and pathname == "/api/v1/sandboxes/sbx-1/schedules/sched-py01":
            self.send_response(204)
            self.end_headers()
            return

        if method == "DELETE" and pathname == "/api/v1/snapshots/snap-py-1":
            self.send_response(204)
            self.end_headers()
            return

        if method == "PUT" and pathname == "/api/v1/environments/claude-prod":
            return self._send_json(
                200,
                {
                    "name": "claude-prod",
                    "repos": (body_json or {}).get("repos", []),
                    "env_vars": (body_json or {}).get("env_vars", {}),
                    "secret_files": [],
                    "setup_script": (body_json or {}).get("setup_script", ""),
                    "safe_for_third_parties": bool((body_json or {}).get("safe_for_third_parties", False)),
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:10:00Z",
                },
            )

        if method == "GET" and pathname == "/api/v1/ssh-keys":
            return self._send_json(
                200,
                [
                    {
                        "id": "sshk-py-1",
                        "name": "laptop",
                        "key_type": "ssh-ed25519",
                        "fingerprint": "SHA256:pyfingerprint",
                        "public_key_preview": "ssh-ed25519 AAAA...user@laptop",
                        "created_at": "2026-01-01T00:00:00Z",
                    }
                ],
            )

        if method == "POST" and pathname == "/api/v1/ssh-keys":
            return self._send_json(
                201,
                {
                    "id": "sshk-py-1",
                    "name": body_json["name"],
                    "key_type": "ssh-ed25519",
                    "fingerprint": "SHA256:pyfingerprint",
                    "public_key_preview": "ssh-ed25519 AAAA...user@laptop",
                    "created_at": "2026-01-01T00:00:00Z",
                },
            )

        if method == "DELETE" and pathname == "/api/v1/ssh-keys/sshk-py-1":
            self.send_response(204)
            self.end_headers()
            return

        if method == "POST" and pathname == "/api/v1/webhooks/whk-1/test":
            return self._send_json(
                200,
                {
                    "webhook_id": "whk-1",
                    "delivered": True,
                    "http_status": 200,
                    "latency_ms": 37,
                    "error": None,
                },
            )

        if method == "GET" and pathname == "/api/v1/audit-logs":
            return self._send_json(
                200,
                {
                    "audit_logs": [
                        {
                            "id": "aud-py-1",
                            "org_id": "org_default",
                            "sandbox_id": qs.get("sandbox_id", ["sbx-1"])[0],
                            "action": qs.get("action", ["secret.created"])[0],
                            "resource_type": "secret",
                            "resource_id": "ANTHROPIC_API_KEY",
                            "actor": "key_1",
                            "summary": "Created secret ANTHROPIC_API_KEY",
                            "metadata": {"limit": qs.get("limit", ["50"])[0]},
                            "created_at": "2026-01-01T00:05:00Z",
                        }
                    ]
                },
            )

        return self._send_json(404, {"error": "not_found", "message": f"unknown {method} {pathname}"})

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")


class Ring0PythonSdkTest(unittest.TestCase):
    server: _MockRing0Server
    thread: threading.Thread
    base_url: str
    client: Ring0Client

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _MockRing0Server()
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base_url = f"http://{host}:{port}"
        cls.client = Ring0Client(
            api_url=f"{cls.base_url}/api/v1/",
            edge_url="https://on.ring0.run/",
            api_key=VALID_KEY,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_auth_and_error_handling(self) -> None:
        unauth = Ring0Client(api_url=self.base_url, api_key="")
        health = unauth.health()
        self.assertEqual(health.status, "ok")
        self.assertEqual(health.service, "ring0-api")
        self.assertNotIn("authorization", self.server.recorded[-1]["headers"])

        with self.assertRaises(Ring0Error) as ctx:
            unauth.list_sandboxes()
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.code, "unauthorized")

        with self.assertRaises(Ring0Error) as ctx402:
            self.client.create_sandbox(name="broke")
        self.assertEqual(ctx402.exception.status, 402)
        self.assertEqual(ctx402.exception.code, "insufficient_credits")

        with self.assertRaises(Ring0Error) as ctx404:
            self.client.get_sandbox("missing")
        self.assertEqual(ctx404.exception.status, 404)
        self.assertEqual(ctx404.exception.code, "not_found")

    def test_sandbox_lifecycle_and_preview_url(self) -> None:
        self.assertEqual(DEFAULT_API_URL, "https://api.ring0.run")
        self.assertEqual(DEFAULT_EDGE_URL, "https://on.ring0.run")
        self.assertEqual(
            self.client.preview_url("sbx-1", 8000),
            "https://sbx-1-8000.on.ring0.run",
        )
        self.assertEqual(
            self.client.preview_url("sbx-1", 8000, "/status"),
            "https://sbx-1-8000.on.ring0.run/status",
        )
        self.assertEqual(
            self.client.preview_url("sbx-1", 8000, "api/health"),
            "https://sbx-1-8000.on.ring0.run/api/health",
        )
        custom_port_edge = Ring0Client(api_url=self.client.api_url, edge_url="https://on.ring0.run:8443", api_key=VALID_KEY)
        self.assertEqual(
            custom_port_edge.preview_url("sbx-1", 3000, "/v1"),
            "https://sbx-1-3000.on.ring0.run:8443/v1",
        )
        for local_edge in ("http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "http://10.0.0.5:8080"):
            local_client = Ring0Client(api_url=self.client.api_url, edge_url=local_edge, api_key=VALID_KEY)
            self.assertEqual(
                local_client.preview_url("sbx-1", 8000, "/status"),
                f"{local_edge}/s/sbx-1/8000/status",
            )
        for bad_label in ("SBX-1", "sbx_1", "sbx.evil", "-sbx", "sbx-", "sbx 1", "a" * 60):
            with self.assertRaises(Ring0Error) as bad_ctx:
                self.client.preview_url(bad_label, 8000)
            self.assertEqual(bad_ctx.exception.code, "invalid_argument")

        policy = NetworkPolicy(
            outbound="allow",
            inbound="ring0-only",
            allow_domains=["api.openai.com"],
            credentials=[
                CredentialRule(
                    domain="api.openai.com",
                    methods=["POST"],
                    path_prefix="/v1/",
                    header_name="Authorization",
                    placeholder="Bearer_DUMMY",
                    secret_ref="sk-live",
                )
            ],
            budgets=[
                BudgetRule(
                    id="b1",
                    domain="api.openai.com",
                    max_requests=50,
                    window_secs=3600,
                )
            ],
            approvals=[
                ApprovalRule(
                    id="a1",
                    domain="api.stripe.com",
                    methods=["POST"],
                    path_prefix="/v1/refunds",
                )
            ],
        )

        created = self.client.create_sandbox(
            name="trainer",
            size="large",
            nested_kvm=True,
            network_policy=policy,
        )
        self.assertEqual(created.size, "large")
        self.assertTrue(created.nested_kvm)
        self.assertEqual(self.server.recorded[-1]["headers"]["authorization"], f"Bearer {VALID_KEY}")
        self.assertEqual(
            self.server.recorded[-1]["body"]["network_policy"]["credentials"][0]["domain"],
            "api.openai.com",
        )

        sandboxes = self.client.list_sandboxes()
        self.assertEqual(len(sandboxes), 1)
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/sandboxes")

        filtered_sandboxes = self.client.list_sandboxes(
            state="running",
            size="small",
            name="worker",
            limit=25,
            offset=5,
        )
        self.assertEqual(len(filtered_sandboxes), 1)
        filtered_parsed = urllib.parse.urlparse(self.server.recorded[-1]["path"])
        filtered_qs = urllib.parse.parse_qs(filtered_parsed.query)
        self.assertEqual(filtered_parsed.path, "/api/v1/sandboxes")
        self.assertEqual(filtered_qs["state"], ["running"])
        self.assertEqual(filtered_qs["size"], ["small"])
        self.assertEqual(filtered_qs["name"], ["worker"])
        self.assertEqual(filtered_qs["limit"], ["25"])
        self.assertEqual(filtered_qs["offset"], ["5"])

        partial_sandboxes = self.client.list_sandboxes(state="hibernated", offset=0)
        self.assertEqual(len(partial_sandboxes), 1)
        partial_qs = urllib.parse.parse_qs(
            urllib.parse.urlparse(self.server.recorded[-1]["path"]).query
        )
        self.assertEqual(partial_qs, {"state": ["hibernated"], "offset": ["0"]})

        fetched = self.client.get_sandbox("sbx-1")
        self.assertEqual(fetched.id, "sbx-1")

        hib = self.client.hibernate_sandbox("sbx-1", archive=True)
        self.assertEqual(hib.sandbox.state, "hibernated")
        self.assertEqual(hib.r2_zstd_mib, 120)

        woken = self.client.wake_sandbox("sbx-1", reason="clean_hibernate")
        self.assertEqual(woken.wake_ms, 344)
        self.assertEqual(woken.generation, 2)

        forked = self.client.fork_sandbox("sbx-1", name="branch-a", mode="live_ram_and_disk")
        self.assertEqual(forked.id, "sbx-fork-py")
        self.assertEqual(self.server.recorded[-1]["body"]["mode"], "live_ram_and_disk")

        stopped = self.client.stop_sandbox("sbx-1", take_final_snapshot=True)
        self.assertEqual(stopped.sandbox.state, "stopped")
        self.assertEqual(stopped.snapshot_id, "snap-final-py")

        self.assertIsNone(self.client.destroy_sandbox("sbx-1"))

    def test_exec_files_desktop_binary_screenshots_and_control_plane(self) -> None:
        exec_res = self.client.exec("sbx-1", "python3 -V", cwd="/app", env={"PYTHONUNBUFFERED": "1"})
        self.assertEqual(exec_res.exit_code, 0)
        self.assertEqual(exec_res.stdout, "ran: python3 -V\n")
        self.assertFalse(exec_res.timed_out)

        w_text = self.client.write_file("sbx-1", "/tmp/a.txt", "hello py", mode=0o644)
        self.assertEqual(w_text.bytes_written, 8)

        w_bin = self.client.write_file("sbx-1", "/tmp/b.bin", b"\x00\x01\x02\x03")
        self.assertEqual(w_bin.bytes_written, 4)
        self.assertEqual(self.server.recorded[-1]["body"]["content_base64"], "AAECAw==")

        r_json = self.client.read_file("sbx-1", "/tmp/a.txt", max_bytes=4096)
        self.assertEqual(r_json.content_utf8, "data:/tmp/a.txt")
        self.assertEqual(r_json.content_bytes(), b"data:/tmp/a.txt")

        r_raw = self.client.read_file("sbx-1", "/tmp/a.txt", raw=True)
        self.assertEqual(r_raw, b"data:/tmp/a.txt")

        pol_res = self.client.update_network_policy("sbx-1", NetworkPolicy(outbound="deny"))
        self.assertTrue(pol_res.applied)

        approvals = self.client.list_approvals("sbx-1")
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0].approval_id, "appr-99")

        resolved = self.client.resolve_approval("sbx-1", "appr-99", approved=True, reason="ok")
        self.assertTrue(resolved.resolved)
        self.assertTrue(resolved.approved)

        desk = self.client.start_desktop("sbx-1", width=1920, height=1080, fps=60)
        self.assertEqual(desk.websocket_port, 6901)

        shot_json = self.client.desktop_screenshot("sbx-1", format="png", raw=False)
        self.assertEqual(shot_json.format, "png")
        self.assertEqual(shot_json.image_bytes(), PNG_BYTES)

        shot_png = self.client.desktop_screenshot("sbx-1", format="png", raw=True)
        self.assertEqual(shot_png, PNG_BYTES)
        self.assertEqual(self.server.recorded[-1]["headers"]["accept"], "image/png")

        shot_webp = self.client.desktop_screenshot("sbx-1", format="webp", raw=True)
        self.assertEqual(shot_webp, WEBP_BYTES)
        self.assertEqual(self.server.recorded[-1]["headers"]["accept"], "image/webp")

        inp = self.client.desktop_input("sbx-1", "type_text", text="hello")
        self.assertEqual(inp.duration_ms, 3)
        self.assertEqual(self.server.recorded[-1]["body"], {"action": "type_text", "text": "hello"})

        self.client.mouse_click("sbx-1", 120, 240, button=1, count=3, modifiers=["ctrl", "shift"])
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {
                "action": "mouse_click",
                "x": 120,
                "y": 240,
                "button": 1,
                "count": 3,
                "modifiers": ["ctrl", "shift"],
            },
        )

        self.client.double_click("sbx-1", 150, 160, modifiers=["alt"])
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {"action": "double_click", "x": 150, "y": 160, "button": 1, "modifiers": ["alt"]},
        )

        self.client.mouse_down("sbx-1", x=10, y=20, button=3)
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {"action": "mouse_down", "button": 3, "x": 10, "y": 20},
        )

        self.client.mouse_up("sbx-1", button=3)
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {"action": "mouse_up", "button": 3},
        )

        self.client.mouse_drag(
            "sbx-1",
            100,
            200,
            500,
            450,
            button=1,
            steps=15,
            modifiers=["shift"],
        )
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {
                "action": "mouse_drag",
                "x": 100,
                "y": 200,
                "end_x": 500,
                "end_y": 450,
                "button": 1,
                "steps": 15,
                "modifiers": ["shift"],
            },
        )

        self.client.key_down("sbx-1", "cmd", target="browser")
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {"action": "key_down", "key": "cmd", "target": "browser"},
        )

        self.client.key_up("sbx-1", "super", target="browser")
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {"action": "key_up", "key": "super", "target": "browser"},
        )

        self.client.desktop_scroll(
            "sbx-1",
            400,
            300,
            delta_y=2,
            delta_x=-6,
            modifiers=["ctrl"],
        )
        self.assertEqual(
            self.server.recorded[-1]["body"],
            {
                "action": "scroll",
                "x": 400,
                "y": 300,
                "delta_y": 2,
                "delta_x": -6,
                "modifiers": ["ctrl"],
            },
        )

        self.assertTrue(self.client.stop_desktop("sbx-1").stopped)

        snap = self.client.create_snapshot("sbx-1", label="ckpt", archive=True)
        self.assertEqual(snap.snapshot_id, "snap-py-1")
        self.assertEqual(len(self.client.list_snapshots()), 1)

        sched = self.client.create_schedule("sbx-1", interval_secs=300, cmd="gt witness patrol")
        self.assertEqual(sched.id, "sched-py01")
        self.assertEqual(len(self.client.list_schedules("sbx-1")), 1)

        bal = self.client.get_balance()
        self.assertAlmostEqual(bal.remaining_credits_usd, 19.982)

        nodes = self.client.list_nodes()
        self.assertEqual(nodes[0].node_id, "node-us-east-1")

    def test_console_parity_endpoints(self) -> None:
        overview = self.client.get_console_overview()
        self.assertEqual(overview.org["id"], "org_default")
        self.assertEqual(overview.counts["secrets"], 1)
        self.assertAlmostEqual(overview.billing.credits_remaining_usd, 19.982)
        self.assertEqual(len(overview.recent_audit_logs), 1)
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/console/overview")

        # Create sandbox with environment + vault secret:<NAME> ref
        self.client.create_sandbox(
            name="vault-py",
            environment="claude-prod",
            network_policy=NetworkPolicy(
                outbound="allow",
                allow_domains=["api.anthropic.com"],
                credentials=[
                    CredentialRule(
                        domain="api.anthropic.com",
                        header_name="x-api-key",
                        placeholder="ph_ant",
                        secret_ref="secret:ANTHROPIC_API_KEY",
                    )
                ],
            ),
        )
        self.assertEqual(self.server.recorded[-1]["body"]["environment"], "claude-prod")
        self.assertEqual(
            self.server.recorded[-1]["body"]["network_policy"]["credentials"][0]["secret_ref"],
            "secret:ANTHROPIC_API_KEY",
        )

        # PATCH /sandboxes/{id}
        patched = self.client.update_sandbox(
            "sbx-1",
            name="renamed-py",
            idle_hibernate_secs=900,
            hard_ttl_secs=172800,
        )
        self.assertEqual(patched.name, "renamed-py")
        self.assertEqual(patched.idle_hibernate_secs, 900)
        self.assertEqual(patched.hard_ttl_secs, 172800)
        self.assertEqual(self.server.recorded[-1]["method"], "PATCH")

        # PATCH /sandboxes/{id}/resize
        resized = self.client.resize_sandbox("sbx-1", "small")
        self.assertEqual(resized.previous_size, "micro")
        self.assertEqual(resized.size, "small")
        self.assertEqual(resized.vcpus, 2)
        self.assertEqual(resized.memory_mib, 4096)
        self.assertEqual(resized.disk_gib, 50)
        self.assertTrue(resized.resized_live)
        self.assertFalse(resized.restarted)
        self.assertTrue(resized.disk_expanded)
        self.assertEqual(resized.detail, "Resized microVM in place without restart.")
        self.assertEqual(resized.sandbox.size, "small")
        self.assertEqual(self.server.recorded[-1]["method"], "PATCH")
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/sandboxes/sbx-1/resize")
        self.assertEqual(self.server.recorded[-1]["body"], {"size": "small"})

        # Encrypted Org Secrets Vault CRUD
        created_secret = self.client.create_secret(
            "ANTHROPIC_API_KEY",
            "sk-ant-real-1234",
            description="Prod key",
            allowed_domains=["api.anthropic.com"],
        )
        self.assertEqual(created_secret.name, "ANTHROPIC_API_KEY")
        self.assertEqual(created_secret.version, 1)

        secrets = self.client.list_secrets()
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0].value_preview, "sk-a...1234")

        fetched_secret = self.client.get_secret("ANTHROPIC_API_KEY")
        self.assertEqual(fetched_secret.name, "ANTHROPIC_API_KEY")

        rotated_secret = self.client.rotate_secret(
            "ANTHROPIC_API_KEY",
            value="sk-ant-rotated-9999",
            description="Rotated",
        )
        self.assertEqual(rotated_secret.version, 2)
        self.assertEqual(rotated_secret.value_preview, "sk-a...9999")
        self.assertEqual(self.server.recorded[-1]["method"], "PUT")

        self.assertIsNone(self.client.delete_secret("ANTHROPIC_API_KEY"))
        self.assertEqual(self.server.recorded[-1]["method"], "DELETE")
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/secrets/ANTHROPIC_API_KEY")

        # Org-wide approvals
        all_approvals = self.client.list_all_approvals()
        self.assertEqual(len(all_approvals), 1)
        self.assertEqual(all_approvals[0].approval_id, "appr-99")
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/approvals")

        # Delete schedule & snapshot
        self.assertIsNone(self.client.delete_schedule("sbx-1", "sched-py01"))
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/sandboxes/sbx-1/schedules/sched-py01")

        self.assertIsNone(self.client.delete_snapshot("snap-py-1"))
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/snapshots/snap-py-1")

        # Upsert environment
        env = self.client.upsert_environment(
            "claude-prod",
            repos=["https://github.com/acme/app"],
            setup_script="npm ci",
            safe_for_third_parties=True,
        )
        self.assertEqual(env.name, "claude-prod")
        self.assertTrue(env.safe_for_third_parties)
        self.assertEqual(self.server.recorded[-1]["method"], "PUT")
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/environments/claude-prod")

        # SSH keys
        added_key = self.client.add_ssh_key(
            "laptop",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@laptop",
        )
        self.assertEqual(added_key.id, "sshk-py-1")
        self.assertEqual(added_key.fingerprint, "SHA256:pyfingerprint")

        keys = self.client.list_ssh_keys()
        self.assertEqual(len(keys), 1)

        self.assertIsNone(self.client.delete_ssh_key("sshk-py-1"))
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/ssh-keys/sshk-py-1")

        # Webhook test ping
        ping = self.client.test_webhook("whk-1")
        self.assertEqual(ping.webhook_id, "whk-1")
        self.assertTrue(ping.delivered)
        self.assertEqual(ping.http_status, 200)
        self.assertEqual(ping.latency_ms, 37)
        self.assertIsNone(ping.error)
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/webhooks/whk-1/test")

        # Audit logs
        logs = self.client.list_audit_logs(limit=25, sandbox_id="sbx-1", action="secret.created")
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].action, "secret.created")
        self.assertEqual(
            self.server.recorded[-1]["path"],
            "/api/v1/audit-logs?limit=25&sandbox_id=sbx-1&action=secret.created",
        )

    def test_timeouts_and_dropped_connections_raise_ring0_error(self) -> None:
        # A server that accepts the connection but never answers: read timeout.
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(1)
        # A server that reads the request and closes without a response.
        closer = socket.socket()
        closer.bind(("127.0.0.1", 0))
        closer.listen(1)

        def close_after_request() -> None:
            conn, _ = closer.accept()
            conn.recv(65536)
            conn.close()

        closer_thread = threading.Thread(target=close_after_request, daemon=True)
        closer_thread.start()
        try:
            silent_port = silent.getsockname()[1]
            slow = Ring0Client(api_url=f"http://127.0.0.1:{silent_port}", api_key=VALID_KEY, timeout=0.5)
            with self.assertRaises(Ring0Error) as ctx_timeout:
                slow.list_sandboxes()
            self.assertEqual(ctx_timeout.exception.status, 0)
            self.assertEqual(ctx_timeout.exception.code, "timeout")
            self.assertEqual(ctx_timeout.exception.path, "/sandboxes")

            closer_port = closer.getsockname()[1]
            dropped = Ring0Client(api_url=f"http://127.0.0.1:{closer_port}", api_key=VALID_KEY, timeout=5)
            with self.assertRaises(Ring0Error) as ctx_dropped:
                dropped.health()
            self.assertEqual(ctx_dropped.exception.status, 0)
            self.assertEqual(ctx_dropped.exception.code, "network_error")
        finally:
            closer_thread.join(timeout=5)
            silent.close()
            closer.close()

    def test_exec_http_timeout_exceeds_server_command_timeout(self) -> None:
        exec_result = {"exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 1, "truncated": False}
        client = Ring0Client(api_url=self.base_url, api_key=VALID_KEY, timeout=60.0)
        with mock.patch.object(Ring0Client, "_request", return_value=exec_result) as req:
            client.exec("sbx-1", "true")
            client.exec("sbx-1", "true", timeout_secs=0)
            client.exec("sbx-1", "true", timeout_secs=300)
        timeouts = [call.kwargs["timeout"] for call in req.call_args_list]
        # Omitted or 0 means the server default of 60s, so the HTTP timeout must exceed it.
        self.assertGreater(timeouts[0], 60.0)
        self.assertGreater(timeouts[1], 60.0)
        self.assertGreater(timeouts[2], 300.0)

    def test_exec_returns_timed_out_command_with_captured_output(self) -> None:
        exec_result = {
            "exit_code": 124,
            "stdout": "partial\n",
            "stderr": "command timed out after 1s\n",
            "duration_ms": 1004,
            "truncated": False,
            "timed_out": True,
        }
        with mock.patch.object(Ring0Client, "_request", return_value=exec_result):
            res = self.client.exec("sbx-1", "echo partial; sleep 5", timeout_secs=1)
        self.assertTrue(res.timed_out)
        self.assertEqual(res.exit_code, 124)
        self.assertEqual(res.stdout, "partial\n")
        self.assertEqual(res.stderr, "command timed out after 1s\n")

    def test_exec_result_without_timed_out_field_is_not_timed_out(self) -> None:
        res = ExecResult.from_dict(
            {"exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 1, "truncated": False}
        )
        self.assertFalse(res.timed_out)

    def test_error_responses_are_closed(self) -> None:
        def fail_once() -> int:
            try:
                self.client.get_sandbox("missing")
            except Ring0Error as exc:
                return exc.status
            return 0

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            self.assertEqual(fail_once(), 404)
            gc.collect()
        leaked = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(leaked, [])

    def test_package_ships_pep561_marker(self) -> None:
        # Without py.typed, type checkers treat the installed package as untyped.
        self.assertTrue((PACKAGE_ROOT / "ring0_sdk" / "py.typed").is_file())
        pyproject = (PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('ring0_sdk = ["py.typed"]', pyproject)

    def test_screenshot_image_bytes_annotation_names_builtin(self) -> None:
        # The `bytes: int` field shadows the builtin in the class body, so a bare `bytes`
        # return annotation resolves to the field for static checkers (mypy: valid-type).
        self.assertEqual(ScreenshotResult.image_bytes.__annotations__["return"], "builtins.bytes")

    def test_default_user_agent_sent_on_requests(self) -> None:
        self.client.health()
        ua = self.server.recorded[-1]["headers"].get("user-agent", "")
        self.assertTrue(ua.startswith("ring0-sdk-python/"), f"unexpected User-Agent: {ua!r}")

    def test_retries_capacity_429_honoring_retry_after_and_skips_quota_429(self) -> None:
        import email.message
        import io
        import urllib.error
        import urllib.request

        def make_http_error(
            code: int, body_obj: dict[str, object], headers: dict[str, str] | None = None
        ) -> urllib.error.HTTPError:
            hdrs = email.message.Message()
            hdrs["Content-Type"] = "application/json"
            for k, v in (headers or {}).items():
                hdrs[k] = v
            raw = json.dumps(body_obj).encode("utf-8")
            return urllib.error.HTTPError(
                "https://api.test/api/v1/sandboxes",
                code,
                "Too Many Requests",
                hdrs,
                io.BytesIO(raw),
            )

        class _FakeResp:
            status = 200

            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self) -> bytes:
                return self._payload

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        # 1. Transient capacity 429 with Retry-After: 30 and body retry_after_secs: 120 (clamped to 60s)
        sleeps: list[float] = []
        side_effects: list[object] = [
            make_http_error(
                429,
                {"error": "resource_exhausted", "message": "busy", "retry_after_secs": 30},
                {"Retry-After": "30"},
            ),
            make_http_error(
                429,
                {"error": "resource_exhausted", "message": "still busy", "retry_after_secs": 120},
            ),
            _FakeResp(json.dumps({"status": "ok"}).encode("utf-8")),
        ]
        client = Ring0Client(api_url="https://api.test", api_key=VALID_KEY)
        self.assertEqual(client.retry_attempts, 3)
        self.assertEqual(client.max_retry_delay_secs, 60.0)
        with (
            mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=side_effects) as m_open,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=sleeps.append),
        ):
            res = client._request("POST", "/sandboxes/sbx-1/fork", body={"name": "f1"})
        self.assertEqual(res, {"status": "ok"})
        self.assertEqual(m_open.call_count, 3)
        self.assertEqual(sleeps, [30.0, 60.0])

        # 2. Plan/quota 429 WITHOUT Retry-After or retry_after_secs MUST NOT retry
        sleeps.clear()
        with (
            mock.patch.object(
                _client_mod._NO_REDIRECT_OPENER,
                "open",
                side_effect=[
                    make_http_error(
                        429,
                        {"error": "concurrency_limit_exceeded", "message": "plan cap reached"},
                    )
                ],
            ) as m_quota,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=sleeps.append),
        ):
            with self.assertRaises(Ring0Error) as ctx_quota:
                client.create_sandbox(name="capped")
        self.assertEqual(m_quota.call_count, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx_quota.exception.status, 429)
        self.assertEqual(ctx_quota.exception.code, "concurrency_limit_exceeded")
        self.assertIsNone(ctx_quota.exception.retry_after_secs)

        # 3. Exhausted capacity 429 exposes retry_after_secs on Ring0Error
        sleeps.clear()
        exhausted = Ring0Client(api_url="https://api.test", api_key=VALID_KEY, retry_attempts=2)
        with (
            mock.patch.object(
                _client_mod._NO_REDIRECT_OPENER,
                "open",
                side_effect=[
                    make_http_error(
                        429,
                        {"error": "resource_exhausted", "message": "full", "retry_after_secs": 30},
                        {"Retry-After": "30"},
                    ),
                    make_http_error(
                        429,
                        {"error": "resource_exhausted", "message": "full", "retry_after_secs": 30},
                        {"Retry-After": "30"},
                    ),
                ],
            ) as m_exh,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=sleeps.append),
        ):
            with self.assertRaises(Ring0Error) as ctx_exh:
                exhausted.create_sandbox(name="full")
        self.assertEqual(m_exh.call_count, 2)
        self.assertEqual(sleeps, [30.0])
        self.assertEqual(ctx_exh.exception.retry_after_secs, 30.0)

        # 4. Non-idempotent POST without Idempotency-Key does NOT retry 503, GET does retry 503
        sleeps.clear()
        with (
            mock.patch.object(
                _client_mod._NO_REDIRECT_OPENER,
                "open",
                side_effect=[make_http_error(503, {"error": "unavailable", "message": "down"})],
            ) as m_post_503,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=sleeps.append),
        ):
            with self.assertRaises(Ring0Error) as ctx_503:
                client.exec("sbx-1", "echo hi")
        self.assertEqual(m_post_503.call_count, 1)
        self.assertEqual(ctx_503.exception.status, 503)

        sleeps.clear()
        with (
            mock.patch.object(
                _client_mod._NO_REDIRECT_OPENER,
                "open",
                side_effect=[
                    make_http_error(503, {"error": "unavailable", "message": "down"}),
                    _FakeResp(json.dumps([]).encode("utf-8")),
                ],
            ) as m_get_503,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=sleeps.append),
        ):
            self.assertEqual(client.list_sandboxes(), [])
        self.assertEqual(m_get_503.call_count, 2)
        self.assertEqual(sleeps, [0.5])

        # 5. Non-loopback plaintext HTTP URL with API key is rejected
        with self.assertRaises(Ring0Error) as ctx_http:
            Ring0Client(api_url="http://api.example.com", api_key=VALID_KEY)
        self.assertEqual(ctx_http.exception.code, "insecure_api_url")

        # 6. create_sandbox auto-generates and reuses Idempotency-Key across 502 retries
        seen_idem_keys: list[str] = []

        def fake_create_open(req, timeout=None):
            seen_idem_keys.append(req.get_header("Idempotency-key") or "")
            if len(seen_idem_keys) == 1:
                raise make_http_error(502, {"error": "bad_gateway", "message": "upstream drop"})
            return _FakeResp(
                json.dumps(
                    {
                        "id": "sbx-idem-1",
                        "name": "idem",
                        "state": "running",
                        "size": "small",
                        "region": "us-east",
                    }
                ).encode("utf-8")
            )

        with (
            mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=fake_create_open),
            mock.patch("ring0_sdk.client.time.sleep", side_effect=lambda _: None),
        ):
            sbx = client.create_sandbox(name="idem")
        self.assertEqual(sbx.id, "sbx-idem-1")
        self.assertEqual(len(seen_idem_keys), 2)
        self.assertTrue(seen_idem_keys[0])
        self.assertEqual(seen_idem_keys[0], seen_idem_keys[1])
        self.assertIs(typing.get_type_hints(ScreenshotResult.image_bytes)["return"], bytes)

    def test_console_overview_paid_plan_null_free_tier_limit(self) -> None:
        # Paid plans have no weekly cap; the API sends an explicit null.
        overview = ConsoleOverview.from_dict(
            {
                "org": {"id": "org-pro", "plan": "pro"},
                "counts": {},
                "billing": {
                    "credits_remaining_usd": 99.5,
                    "current_burn_rate_usd_per_hr": 0.018,
                    "free_tier_weekly_limit_secs": None,
                    "free_tier_weekly_used_secs": 0,
                },
                "recent_audit_logs": [],
            }
        )
        self.assertIsNone(overview.billing.free_tier_weekly_limit_secs)
        self.assertEqual(overview.billing.free_tier_weekly_used_secs, 0)
        self.assertAlmostEqual(overview.billing.credits_remaining_usd, 99.5)


class _ParityMockServer(ThreadingHTTPServer):
    def __init__(self) -> None:
        self.recorded: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _ParityMockHandler)


class _ParityMockHandler(BaseHTTPRequestHandler):
    server: _ParityMockServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b""
        body_json = json.loads(raw_body.decode("utf-8")) if raw_body else None
        self.server.recorded.append(
            {
                "method": method,
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "body": body_json,
            }
        )

        parsed = urllib.parse.urlparse(self.path)
        p = parsed.path

        if method == "GET" and p == "/api/v1/.well-known/ring0-receipt-keys.json":
            return self._send_json(
                200, {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "r0-ed25519-py", "x": "abc"}]}
            )
        if method == "GET" and p == "/api/v1/billing/plans":
            return self._send_json(
                200,
                {
                    "current_plan": "indie",
                    "plans": [
                        {
                            "id": "indie",
                            "name": "Indie",
                            "monthly_price_usd": 20,
                            "included_credits_usd": 20,
                            "credits_recurring": True,
                            "max_concurrent_sandboxes": 16,
                            "max_stored_sandboxes": 50,
                            "max_active_vcpus": 16,
                            "max_active_ram_mib": 32768,
                            "max_size": "large",
                            "allow_xlarge": False,
                            "allowed_sizes": ["micro", "small", "default", "large"],
                            "max_manual_snapshots": 15,
                            "max_snapshot_storage_mib": 61440,
                            "max_volumes": 3,
                            "max_volume_size_gib": 60,
                            "max_volume_total_gib": 60,
                            "max_rewind_checkpoints": 16,
                            "max_forensic_storage_mib": 51200,
                            "max_debug_artifacts": 10,
                            "max_debug_artifact_ttl_hours": 72,
                            "max_vcr_cassettes": 250,
                            "max_vcr_storage_mib": 2048,
                            "max_custom_templates": 10,
                            "max_custom_warm_pool_vms": 1,
                            "max_sleeping_storage_mib": 512000,
                            "audit_retention_days": 30,
                            "idle_cleanup_days": None,
                            "shared_slack_support": False,
                        }
                    ],
                },
            )

        if self.headers.get("Authorization") != f"Bearer {VALID_KEY}":
            return self._send_json(401, {"error": "unauthorized", "message": "missing token"})

        if method == "GET" and p == "/api/v1/billing/balance":
            return self._send_json(
                200,
                {
                    "plan_tier": "indie",
                    "max_concurrent_sandboxes": 16,
                    "max_stored_sandboxes": 50,
                    "max_active_vcpus": 16,
                    "max_active_ram_mib": 32768,
                    "active_vcpus": 1,
                    "active_ram_mib": 2048,
                    "stored_sandboxes": 2,
                    "forensic_storage_mib": 64,
                    "vcr_storage_mib": 12,
                    "sleeping_storage_mib": 512,
                    "active_debug_artifacts": 1,
                    "vcr_cassettes_count": 3,
                    "starting_credits_usd": 20.0,
                    "spent_usd": 0.0,
                    "settled_spent_usd": 0.0,
                    "accrued_unsettled_usd": 0.0,
                    "remaining_credits_usd": 20.0,
                    "running_sandboxes": 1,
                    "hibernated_sandboxes": 1,
                    "stopped_sandboxes": 0,
                    "current_burn_rate_usd_per_hr": 0.018,
                    "total_running_secs": 0,
                    "per_sandbox": [],
                    "recent_entries": [],
                },
            )

        sbx = _sample_sandbox(
            id="sbx-1",
            attached_volumes=[
                {
                    "volume_id": "vol-1",
                    "volume_slug": "monorepo",
                    "revision": "v1",
                    "mount_path": "/workspace",
                    "read_only": False,
                    "volume_index": 0,
                }
            ],
        )
        rcpt = {
            "id": "rcpt-py-1",
            "org_id": "org-1",
            "sandbox_id": "sbx-1",
            "trigger": "manual",
            "key_id": "r0-ed25519-py",
            "payload_sha256": "deadbeef",
            "issued_at": "2026-12-07T00:00:00Z",
            "envelope": {
                "payloadType": "application/vnd.ring0.execution-receipt+json",
                "payload": "e30=",
                "signatures": [{"keyid": "r0-ed25519-py", "sig": "sig"}],
            },
            "receipt": {"receipt_id": "rcpt-py-1", "sandbox_id": "sbx-1"},
        }
        race = {
            "race": {
                "id": "race-1",
                "org_id": "org-1",
                "source_sandbox_id": "sbx-1",
                "name": "solve",
                "status": "running",
                "budget_group_id": "bg-1",
                "max_compute_cost_usd": 1.5,
                "branch_ids": ["sbx-b1", "sbx-b2"],
            },
            "branches": [sbx],
            "total_compute_cost_usd": 0.08,
        }
        stack = {
            "stack": {
                "id": "stk-1",
                "org_id": "org-1",
                "name": "app-mesh",
                "vlan_id": "vlan-1",
                "node_id": "ny2-01",
                "members": [{"service_name": "agent", "sandbox_id": "sbx-1"}],
            },
            "members": [
                {
                    "service_name": "agent",
                    "internal_hostname": "agent.internal",
                    "sandbox_id": "sbx-1",
                    "sandbox": sbx,
                }
            ],
        }
        vol = {
            "id": "vol-1",
            "org_id": "org-1",
            "name": "monorepo",
            "slug": "monorepo",
            "node_id": "ny2-01",
            "region": "us-east",
            "size_gib": 50,
            "latest_revision": "v2",
            "revisions": [{"revision": "v2", "source_sandbox_id": "sbx-1"}],
            "attached_sandbox_ids": ["sbx-1"],
        }

        if method == "DELETE" and (
            p.startswith("/api/v1/environments/")
            or p.startswith("/api/v1/webhooks/")
            or p.startswith("/api/v1/api-keys/")
        ):
            self.send_response(204)
            self.end_headers()
            return
        if method == "POST" and p == "/api/v1/ws/ticket":
            return self._send_json(200, {"ticket": "wst_1", "expires_in_secs": 60, "ws_url": "wss://api.ring0.run/api/v1/ws?ticket=wst_1"})
        if method == "POST" and p == "/api/v1/sandboxes":
            return self._send_json(201, sbx)
        if method == "POST" and p == "/api/v1/sandboxes/sbx-1/recover":
            return self._send_json(201, sbx)
        if method == "GET" and p == "/api/v1/sandboxes/sbx-1/metrics":
            return self._send_json(200, {"sandbox_id": "sbx-1", "range": "24h", "points": [], "top_processes": [], "latest": None})
        if method == "POST" and p == "/api/v1/sandboxes/sbx-1/approvals/apr-1":
            return self._send_json(200, {"resolved": True, "approval_id": "apr-1", "approved": True, "woke_sandbox": True, "wake_ms": 290})
        if p == "/api/v1/sandboxes/sbx-1/network-policy/observations":
            return self._send_json(200, {"sandbox_id": "sbx-1", "outbound": "learn", "auto_locked": False, "allow_domains": [], "observed_domains": [], "blocked_domains": [], "suggested_wildcards": []})
        if p == "/api/v1/sandboxes/sbx-1/network-policy/lock":
            return self._send_json(200, {"sandbox_id": "sbx-1", "outbound": "allow", "allow_domains": ["api.github.com"]})
        if p == "/api/v1/sandboxes/sbx-1/network-policy/allow-domain":
            return self._send_json(200, {"sandbox_id": "sbx-1", "outbound": "allow", "domain": "*.github.com", "allow_domains": ["*.github.com"]})
        if p == "/api/v1/sandboxes/sbx-1/network-policy/relearn":
            return self._send_json(200, {"sandbox_id": "sbx-1", "outbound": "learn", "learn_window_secs": 3600, "allow_domains": []})
        if p == "/api/v1/sandboxes/sbx-1/browser":
            return self._send_json(200, {"sandbox_id": "sbx-1", "websocket_port": 6081, "cdp_port": 9222, "display": ":100"} if method == "POST" else {"stopped": True})
        if p == "/api/v1/sandboxes/sbx-1/desktop/record":
            return self._send_json(200, {"sandbox_id": "sbx-1", "recording": method != "DELETE", "stopped": method == "DELETE", "target": "desktop", "output_path": "/tmp/out.mp4", "fps": 30})
        if method == "POST" and p == "/api/v1/sandboxes/sbx-1/receipt":
            return self._send_json(201, rcpt)
        if method == "GET" and p in ("/api/v1/sandboxes/sbx-1/receipts", "/api/v1/receipts"):
            return self._send_json(200, {"receipts": [rcpt]})
        if method == "GET" and p == "/api/v1/receipts/rcpt-py-1":
            return self._send_json(200, rcpt)
        if method == "POST" and p == "/api/v1/receipts/verify":
            return self._send_json(200, {"valid": True, "key_id": "r0-ed25519-py", "payload_sha256": "deadbeef", "receipt": rcpt["receipt"]})
        if method == "POST" and p == "/api/v1/sandboxes/sbx-1/race":
            return self._send_json(201, race)
        if method == "GET" and p == "/api/v1/races":
            return self._send_json(200, {"races": [race]})
        if method == "GET" and p == "/api/v1/races/race-1":
            return self._send_json(200, race)
        if method == "GET" and p == "/api/v1/races/race-1/diffs":
            return self._send_json(200, {"race_id": "race-1", "path": "/workspace", "diffs": []})
        if method == "POST" and p == "/api/v1/races/race-1/promote":
            return self._send_json(200, {"race": race["race"], "winner": sbx, "receipt": rcpt, "reaped_sandbox_ids": ["sbx-b2"]})
        if method == "DELETE" and p == "/api/v1/races/race-1":
            return self._send_json(200, {"race": race["race"], "reaped_sandbox_ids": []})
        if method == "POST" and p == "/api/v1/stacks":
            return self._send_json(201, stack)
        if method == "GET" and p == "/api/v1/stacks":
            return self._send_json(200, {"stacks": [stack]})
        if p.startswith("/api/v1/stacks/stk-1"):
            if method == "DELETE":
                return self._send_json(200, {"deleted": True, "stack_id": "stk-1", "destroyed_sandbox_ids": ["sbx-1"]})
            return self._send_json(200, stack)
        if method == "POST" and p == "/api/v1/volumes":
            return self._send_json(201, vol)
        if method == "GET" and p == "/api/v1/volumes":
            return self._send_json(200, {"volumes": [vol]})
        if p.startswith("/api/v1/volumes/monorepo"):
            if method == "DELETE":
                return self._send_json(200, {"deleted": True, "volume_id": "vol-1"})
            return self._send_json(200, vol)
        if p == "/api/v1/vlans":
            v = {"id": "v-1", "org_id": "org-1", "slug": "mesh", "name": "Mesh", "cidr": "10.90.0.0/24", "is_default": False}
            return self._send_json(200, {"vlans": [v]} if method == "GET" else {"vlan": v})
        if p == "/api/v1/vlans/mesh":
            return self._send_json(200, {"deleted": True, "vlan_id": "v-1", "slug": "mesh"})
        if p == "/api/v1/sandboxes/sbx-1/vlan":
            return self._send_json(200, {"sandbox": sbx})
        if p == "/api/v1/environments":
            return self._send_json(200, [])
        if p == "/api/v1/environments/dev":
            return self._send_json(200, {"name": "dev", "repos": [], "env_vars": {}, "secret_files": [], "setup_script": "", "safe_for_third_parties": False})
        if p == "/api/v1/webhooks":
            return self._send_json(200, [] if method == "GET" else {"id": "wh-1", "url": "https://example.com/hook", "events": ["approval.required"], "enabled": True})
        if p == "/api/v1/webhooks/wh-1/rotate":
            return self._send_json(200, {"id": "wh-1", "url": "https://example.com/hook", "events": ["approval.required"], "enabled": True, "secret": "whsec_2"})
        if p == "/api/v1/api-keys":
            return self._send_json(200, [] if method == "GET" else {"id": "k-1", "name": "ci", "key_prefix": "r0_abc", "auto_scope_mode": "learning"})
        if p.startswith("/api/v1/api-keys/k-1/"):
            return self._send_json(200, {"id": "k-1", "name": "ci", "key_prefix": "r0_abc", "auto_scope_mode": "locked", "scopes": ["sandboxes:read"]})
        if p == "/api/v1/orgs":
            org = {"id": "org-2", "slug": "team", "name": "Team", "role": "owner", "is_primary": False, "is_active": False, "plan_tier": "pro"}
            return self._send_json(200, {"active_org_id": "org-1", "orgs": [org]} if method == "GET" else {"org": org})
        if p == "/api/v1/orgs/org-2":
            org = {"id": "org-2", "slug": "team", "name": "Team 2", "role": "owner", "is_primary": False, "is_active": False, "plan_tier": "pro"}
            return self._send_json(200, {"org": org} if method == "PATCH" else {"deleted": True, "org_id": "org-2", "active_org_id": "org-1"})
        if p == "/api/v1/orgs/active":
            return self._send_json(200, {"active_org_id": "org-2", "org": None, "orgs": []})
        if p.startswith("/api/v1/integrations/github-actions"):
            if p.endswith("/jobs"):
                return self._send_json(200, {"jobs": []})
            if "/jobs/" in p:
                return self._send_json(200, {"id": "job-1", "status": "completed"})
            return self._send_json(200, {"integrations": []} if method == "GET" and p.endswith("github-actions") else {"id": "int-1", "deleted": True})
        return self._send_json(404, {"error": "not_found", "message": f"unknown {method} {p}"})

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")


class TestApiParity(unittest.TestCase):
    server: _ParityMockServer
    thread: threading.Thread
    client: Ring0Client

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ParityMockServer()
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.client = Ring0Client(api_url=f"http://{host}:{port}", api_key=VALID_KEY)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_full_api_parity_surface(self) -> None:
        # Create sandbox with volumes, vlan, hibernate-on-approval-hold, wire rules (Git/Postgres/SSH), and gRPC rules
        sbx = self.client.create_sandbox(
            name="agent-1",
            vlan="mesh",
            volumes=[VolumeMountSpec(volume="monorepo", revision="v1", mount_path="/workspace")],
            network_policy=NetworkPolicy(
                outbound="allow",
                allow_domains=["github.com", "grpc.billing.example.com"],
                credentials=[
                    CredentialRule(
                        domain="grpc.billing.example.com",
                        methods=["POST"],
                        path_prefix="/acme.billing.v1.BillingService/",
                        header_name="authorization",
                        placeholder="Bearer placeholder_billing",
                        secret_ref="secret:BILLING_GRPC_TOKEN",
                    )
                ],
                budgets=[
                    BudgetRule(
                        id="grpc-charge-cap",
                        domain="grpc.billing.example.com",
                        methods=["POST"],
                        path_prefix="/acme.billing.v1.BillingService/CreateCharge",
                        max_requests=20,
                        window_secs=3600,
                    )
                ],
                approvals=[
                    ApprovalRule(id="deploy", domain="api.prod.example", hibernate_after_secs=60),
                    ApprovalRule(
                        id="grpc-charge-gate",
                        domain="grpc.billing.example.com",
                        methods=["POST"],
                        path_prefix="/acme.billing.v1.BillingService/CreateCharge",
                        timeout_secs=300,
                        hibernate_after_secs=60,
                    ),
                ],
                git_rules=[GitPushRule(domain="github.com", protected_refs=["refs/heads/main"])],
                postgres_rules=[
                    PostgresProxyRule(
                        upstream_host="db.internal",
                        upstream_database="staging",
                        upstream_user="readonly",
                        upstream_password="secret:PG_PASS",
                        upstream_tls=True,
                        mode="approve_writes",
                    )
                ],
                ssh_rules=[
                    SshProxyRule(
                        id="ssh-github",
                        host_alias="ssh.internal",
                        listen_port=22,
                        upstream_host="github.com",
                        upstream_port=22,
                        upstream_user="git",
                        credential_value="secret:GITHUB_DEPLOY_KEY",
                        dummy_user="git",
                        upstream_host_key_sha256="SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
                        allow_commands=[],
                        allow_ref_prefixes=["refs/heads/feat/"],
                        protected_refs=["refs/heads/main", "refs/heads/master"],
                        require_approval_on_protected=True,
                        require_approval_on_delete=True,
                        require_approval_on_unknown_cmd=False,
                        approval_timeout_secs=300,
                        approval_hibernate_after_secs=60,
                        approval_webhook_url="",
                    )
                ],
                redis_rules=[
                    RedisProxyRule(
                        id="redis-staging",
                        host_alias="redis.internal",
                        listen_port=6379,
                        upstream_host="redis.staging.example.com",
                        upstream_port=6379,
                        upstream_username="agent_ro",
                        upstream_password="secret:STAGING_REDIS_PASS",
                        upstream_tls=True,
                        upstream_db=2,
                        dummy_password="dummy_redis_pw",
                        mode="approve_writes",
                        allow_key_prefixes=["agent:", "cache:"],
                        approval_timeout_secs=300,
                        approval_hibernate_after_secs=60,
                        approval_webhook_url="",
                    )
                ],
                mysql_rules=[
                    MySqlProxyRule(
                        id="mysql-staging",
                        host_alias="mysql.internal",
                        listen_port=3306,
                        upstream_host="mysql.staging.example.com",
                        upstream_port=3306,
                        upstream_database="staging_app",
                        upstream_user="app_svc",
                        upstream_password="secret:STAGING_MYSQL_PASS",
                        upstream_tls=True,
                        dummy_user="agent",
                        dummy_password="dummy_mysql_pw",
                        mode="approve_destructive",
                        approval_timeout_secs=300,
                        approval_hibernate_after_secs=60,
                        approval_webhook_url="",
                    )
                ],
                mongo_rules=[
                    MongoProxyRule(
                        id="mongo-staging",
                        host_alias="mongo.internal",
                        listen_port=27017,
                        upstream_host="mongo.staging.example.com",
                        upstream_port=27017,
                        upstream_database="staging_app",
                        auth_source="admin",
                        upstream_user="app_svc",
                        upstream_password="secret:STAGING_MONGO_PASS",
                        upstream_tls=True,
                        dummy_user="agent",
                        dummy_password="dummy_mongo_pw",
                        mode="approve_writes",
                        approval_timeout_secs=300,
                        approval_hibernate_after_secs=60,
                        approval_webhook_url="",
                    )
                ],
                kafka_rules=[
                    KafkaProxyRule(
                        id="kafka-staging",
                        host_alias="kafka.internal",
                        listen_port=9092,
                        upstream_host="kafka.staging.example.com",
                        upstream_port=9092,
                        sasl_mechanism="SCRAM-SHA-256",
                        sasl_username="kafka_svc",
                        sasl_password="secret:STAGING_KAFKA_PASS",
                        upstream_tls=True,
                        dummy_username="agent",
                        dummy_password="dummy_kafka_pw",
                        mode="approve_destructive",
                        allow_topics=["events.staging", "agent-tasks"],
                        approval_timeout_secs=300,
                        approval_hibernate_after_secs=60,
                        approval_webhook_url="",
                    )
                ],
                budget_group_id="bg-1",
            ),
        )
        self.assertEqual(sbx.attached_volumes[0].volume_slug, "monorepo")
        self.assertEqual(self.server.recorded[-1]["body"]["vlan"], "mesh")
        self.assertEqual(len(self.server.recorded[-1]["body"]["volumes"]), 1)
        sent_policy = self.server.recorded[-1]["body"]["network_policy"]
        self.assertEqual(len(sent_policy["ssh_rules"]), 1)
        sent_ssh = sent_policy["ssh_rules"][0]
        self.assertEqual(sent_ssh["id"], "ssh-github")
        self.assertEqual(sent_ssh["host_alias"], "ssh.internal")
        self.assertEqual(sent_ssh["listen_port"], 22)
        self.assertEqual(sent_ssh["upstream_host"], "github.com")
        self.assertEqual(sent_ssh["upstream_port"], 22)
        self.assertEqual(sent_ssh["upstream_user"], "git")
        self.assertEqual(sent_ssh["credential_value"], "secret:GITHUB_DEPLOY_KEY")
        self.assertEqual(sent_ssh["dummy_user"], "git")
        self.assertEqual(
            sent_ssh["upstream_host_key_sha256"],
            "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
        )
        self.assertEqual(sent_ssh["allow_commands"], [])
        self.assertEqual(sent_ssh["allow_ref_prefixes"], ["refs/heads/feat/"])
        self.assertEqual(sent_ssh["protected_refs"], ["refs/heads/main", "refs/heads/master"])
        self.assertTrue(sent_ssh["require_approval_on_protected"])
        self.assertTrue(sent_ssh["require_approval_on_delete"])
        self.assertFalse(sent_ssh["require_approval_on_unknown_cmd"])
        self.assertEqual(sent_ssh["approval_timeout_secs"], 300)
        self.assertEqual(sent_ssh["approval_hibernate_after_secs"], 60)
        self.assertEqual(sent_ssh["approval_webhook_url"], "")
        self.assertEqual(len(sent_policy["redis_rules"]), 1)
        sent_redis = sent_policy["redis_rules"][0]
        self.assertEqual(sent_redis["id"], "redis-staging")
        self.assertEqual(sent_redis["host_alias"], "redis.internal")
        self.assertEqual(sent_redis["listen_port"], 6379)
        self.assertEqual(sent_redis["upstream_host"], "redis.staging.example.com")
        self.assertEqual(sent_redis["upstream_port"], 6379)
        self.assertEqual(sent_redis["upstream_username"], "agent_ro")
        self.assertEqual(sent_redis["upstream_password"], "secret:STAGING_REDIS_PASS")
        self.assertTrue(sent_redis["upstream_tls"])
        self.assertEqual(sent_redis["upstream_db"], 2)
        self.assertEqual(sent_redis["dummy_password"], "dummy_redis_pw")
        self.assertEqual(sent_redis["mode"], "approve_writes")
        self.assertEqual(sent_redis["allow_key_prefixes"], ["agent:", "cache:"])
        self.assertEqual(sent_redis["approval_timeout_secs"], 300)
        self.assertEqual(sent_redis["approval_hibernate_after_secs"], 60)
        self.assertEqual(len(sent_policy["mysql_rules"]), 1)
        sent_mysql = sent_policy["mysql_rules"][0]
        self.assertEqual(sent_mysql["id"], "mysql-staging")
        self.assertEqual(sent_mysql["host_alias"], "mysql.internal")
        self.assertEqual(sent_mysql["listen_port"], 3306)
        self.assertEqual(sent_mysql["upstream_host"], "mysql.staging.example.com")
        self.assertEqual(sent_mysql["upstream_port"], 3306)
        self.assertEqual(sent_mysql["upstream_database"], "staging_app")
        self.assertEqual(sent_mysql["upstream_user"], "app_svc")
        self.assertEqual(sent_mysql["upstream_password"], "secret:STAGING_MYSQL_PASS")
        self.assertTrue(sent_mysql["upstream_tls"])
        self.assertEqual(sent_mysql["dummy_user"], "agent")
        self.assertEqual(sent_mysql["dummy_password"], "dummy_mysql_pw")
        self.assertEqual(sent_mysql["mode"], "approve_destructive")
        self.assertEqual(sent_mysql["approval_timeout_secs"], 300)
        self.assertEqual(sent_mysql["approval_hibernate_after_secs"], 60)
        self.assertEqual(len(sent_policy["mongo_rules"]), 1)
        sent_mongo = sent_policy["mongo_rules"][0]
        self.assertEqual(sent_mongo["id"], "mongo-staging")
        self.assertEqual(sent_mongo["host_alias"], "mongo.internal")
        self.assertEqual(sent_mongo["listen_port"], 27017)
        self.assertEqual(sent_mongo["upstream_host"], "mongo.staging.example.com")
        self.assertEqual(sent_mongo["upstream_port"], 27017)
        self.assertEqual(sent_mongo["upstream_database"], "staging_app")
        self.assertEqual(sent_mongo["auth_source"], "admin")
        self.assertEqual(sent_mongo["upstream_user"], "app_svc")
        self.assertEqual(sent_mongo["upstream_password"], "secret:STAGING_MONGO_PASS")
        self.assertTrue(sent_mongo["upstream_tls"])
        self.assertEqual(sent_mongo["dummy_user"], "agent")
        self.assertEqual(sent_mongo["dummy_password"], "dummy_mongo_pw")
        self.assertEqual(sent_mongo["mode"], "approve_writes")
        self.assertEqual(sent_mongo["approval_timeout_secs"], 300)
        self.assertEqual(sent_mongo["approval_hibernate_after_secs"], 60)
        self.assertEqual(len(sent_policy["kafka_rules"]), 1)
        sent_kafka = sent_policy["kafka_rules"][0]
        self.assertEqual(sent_kafka["id"], "kafka-staging")
        self.assertEqual(sent_kafka["host_alias"], "kafka.internal")
        self.assertEqual(sent_kafka["listen_port"], 9092)
        self.assertEqual(sent_kafka["upstream_host"], "kafka.staging.example.com")
        self.assertEqual(sent_kafka["upstream_port"], 9092)
        self.assertEqual(sent_kafka["sasl_mechanism"], "SCRAM-SHA-256")
        self.assertEqual(sent_kafka["sasl_username"], "kafka_svc")
        self.assertEqual(sent_kafka["sasl_password"], "secret:STAGING_KAFKA_PASS")
        self.assertTrue(sent_kafka["upstream_tls"])
        self.assertEqual(sent_kafka["dummy_username"], "agent")
        self.assertEqual(sent_kafka["dummy_password"], "dummy_kafka_pw")
        self.assertEqual(sent_kafka["mode"], "approve_destructive")
        self.assertEqual(sent_kafka["allow_topics"], ["events.staging", "agent-tasks"])
        self.assertEqual(sent_kafka["approval_timeout_secs"], 300)
        self.assertEqual(sent_kafka["approval_hibernate_after_secs"], 60)
        roundtrip_policy = NetworkPolicy.from_dict(sent_policy)
        self.assertEqual(len(roundtrip_policy.ssh_rules), 1)
        self.assertEqual(roundtrip_policy.ssh_rules[0].to_dict(), sent_ssh)
        self.assertEqual(len(roundtrip_policy.redis_rules), 1)
        self.assertEqual(roundtrip_policy.redis_rules[0].to_dict(), sent_redis)
        self.assertEqual(len(roundtrip_policy.mysql_rules), 1)
        self.assertEqual(roundtrip_policy.mysql_rules[0].to_dict(), sent_mysql)
        self.assertEqual(len(roundtrip_policy.mongo_rules), 1)
        self.assertEqual(roundtrip_policy.mongo_rules[0].to_dict(), sent_mongo)
        self.assertEqual(len(roundtrip_policy.kafka_rules), 1)
        self.assertEqual(roundtrip_policy.kafka_rules[0].to_dict(), sent_kafka)
        # Defaults check for minimal RedisProxyRule, MySqlProxyRule, MongoProxyRule, and KafkaProxyRule
        default_redis = RedisProxyRule.from_dict({"upstream_host": "r.example.com"})
        self.assertEqual(default_redis.host_alias, "redis.internal")
        self.assertEqual(default_redis.listen_port, 6379)
        self.assertEqual(default_redis.upstream_port, 6379)
        self.assertTrue(default_redis.upstream_tls)
        self.assertEqual(default_redis.upstream_db, 0)
        self.assertEqual(default_redis.mode, "read_only")
        default_mysql = MySqlProxyRule.from_dict(
            {
                "upstream_host": "m.example.com",
                "upstream_user": "svc",
                "upstream_password": "secret:MYSQL_PW",
            }
        )
        self.assertEqual(default_mysql.host_alias, "mysql.internal")
        self.assertEqual(default_mysql.listen_port, 3306)
        self.assertEqual(default_mysql.upstream_port, 3306)
        self.assertTrue(default_mysql.upstream_tls)
        self.assertEqual(default_mysql.mode, "read_only")
        default_mongo = MongoProxyRule.from_dict(
            {
                "upstream_host": "mg.example.com",
                "upstream_user": "svc",
                "upstream_password": "secret:MONGO_PW",
            }
        )
        self.assertEqual(default_mongo.host_alias, "mongo.internal")
        self.assertEqual(default_mongo.listen_port, 27017)
        self.assertEqual(default_mongo.upstream_port, 27017)
        self.assertEqual(default_mongo.auth_source, "admin")
        self.assertTrue(default_mongo.upstream_tls)
        self.assertEqual(default_mongo.mode, "read_only")
        default_kafka = KafkaProxyRule.from_dict({"upstream_host": "k.example.com"})
        self.assertEqual(default_kafka.host_alias, "kafka.internal")
        self.assertEqual(default_kafka.listen_port, 9092)
        self.assertEqual(default_kafka.upstream_port, 9092)
        self.assertEqual(default_kafka.sasl_mechanism, "SCRAM-SHA-256")
        self.assertTrue(default_kafka.upstream_tls)
        self.assertEqual(default_kafka.mode, "read_only")
        self.assertEqual(default_kafka.allow_topics, [])
        self.assertEqual(
            roundtrip_policy.credentials[0].path_prefix, "/acme.billing.v1.BillingService/"
        )
        self.assertEqual(
            roundtrip_policy.approvals[1].path_prefix,
            "/acme.billing.v1.BillingService/CreateCharge",
        )

        # Approval wake telemetry + WS ticket + recover + metrics
        resolved = self.client.resolve_approval("sbx-1", "apr-1", approved=True)
        self.assertTrue(resolved.woke_sandbox)
        self.assertEqual(resolved.wake_ms, 290)
        self.assertEqual(self.client.create_ws_ticket().ticket, "wst_1")
        self.assertEqual(self.client.recover_sandbox("sbx-1", snapshot_id="snap-1").id, "sbx-1")
        self.assertEqual(self.client.get_sandbox_metrics("sbx-1", range="24h").range, "24h")

        # Signed execution receipts (JWKS unauthenticated)
        jwks = self.client.get_receipt_jwks()
        self.assertEqual(jwks.keys[0].kid, "r0-ed25519-py")
        self.assertIsNone(self.server.recorded[-1]["auth"])
        issued = self.client.issue_sandbox_receipt("sbx-1", workspace_diff_sha256="deadbeef")
        self.assertEqual(issued.id, "rcpt-py-1")
        self.assertEqual(len(self.client.list_sandbox_receipts("sbx-1", limit=10)), 1)
        self.assertEqual(len(self.client.list_org_receipts(limit=10)), 1)
        self.assertEqual(self.client.get_receipt("rcpt-py-1").key_id, "r0-ed25519-py")
        verified = self.client.verify_receipt_envelope(issued.envelope)
        self.assertTrue(verified.valid)
        self.assertIsInstance(issued.envelope, DsseEnvelope)

        # Races
        race = self.client.start_race(
            "sbx-1",
            count=2,
            name="solve",
            max_compute_cost_usd=1.5,
            budgets=[BudgetRule(id="b1", domain="api.openai.com", max_requests=10, window_secs=60)],
        )
        self.assertEqual(race.race.id, "race-1")
        self.assertEqual(len(self.client.list_races()), 1)
        self.assertAlmostEqual(self.client.get_race("race-1").total_compute_cost_usd, 0.08)
        self.assertEqual(self.client.get_race_diffs("race-1", path="/workspace/src").race_id, "race-1")
        promoted = self.client.promote_race("race-1", winner_sandbox_id="sbx-b1")
        self.assertEqual(promoted.reaped_sandbox_ids, ["sbx-b2"])
        self.client.cancel_race("race-1", keep_branches=True)
        self.assertEqual(self.server.recorded[-1]["path"], "/api/v1/races/race-1?keep_branches=true")

        # Stacks
        stk = self.client.create_stack(
            name="app-mesh",
            services=[StackServiceSpec(name="agent", size="default")],
        )
        self.assertEqual(stk.stack.id, "stk-1")
        self.assertEqual(len(self.client.list_stacks()), 1)
        self.assertEqual(self.client.get_stack("stk-1").members[0].internal_hostname, "agent.internal")
        self.client.hibernate_stack("stk-1")
        self.client.wake_stack("stk-1")
        self.client.fork_stack("stk-1", name="app-mesh-copy", mode="live_ram_and_disk")
        self.assertTrue(self.client.delete_stack("stk-1")["deleted"])

        # CoW Base Volumes
        vol = self.client.create_volume(name="monorepo", size_gib=50)
        self.assertEqual(vol.slug, "monorepo")
        self.assertEqual(len(self.client.list_volumes()), 1)
        self.assertEqual(self.client.get_volume("monorepo").latest_revision, "v2")
        self.client.snapshot_volume("monorepo", sandbox_id="sbx-1", revision="v2")
        self.assertTrue(self.client.delete_volume("monorepo")["deleted"])

        # Auto-tighten network policy, browser/recording, VLANs, envs, webhooks, API keys, orgs, GHA
        self.assertEqual(self.client.get_network_policy_observations("sbx-1").outbound, "learn")
        self.assertEqual(self.client.lock_network_policy("sbx-1")["outbound"], "allow")
        self.assertEqual(self.client.allow_network_policy_domain("sbx-1", "*.github.com")["domain"], "*.github.com")
        self.assertEqual(self.client.relearn_network_policy("sbx-1", window_secs=3600)["outbound"], "learn")
        self.assertEqual(self.client.start_browser("sbx-1", url="https://example.com").cdp_port, 9222)
        self.assertTrue(self.client.stop_browser("sbx-1").stopped)
        self.assertTrue(self.client.start_desktop_recording("sbx-1", target="desktop", fps=30).recording)
        self.assertEqual(self.client.get_desktop_recording_status("sbx-1", target="desktop").target, "desktop")
        self.assertTrue(self.client.stop_desktop_recording("sbx-1", target="desktop").stopped)
        self.assertEqual(len(self.client.list_vlans()), 1)
        self.assertEqual(self.client.create_vlan(name="Mesh", slug="mesh").slug, "mesh")
        self.assertEqual(self.client.attach_sandbox_vlan("sbx-1", "mesh").id, "sbx-1")
        self.assertEqual(self.client.detach_sandbox_vlan("sbx-1").id, "sbx-1")
        self.assertTrue(self.client.delete_vlan("mesh")["deleted"])
        self.assertEqual(self.client.list_environments(), [])
        self.assertEqual(self.client.get_environment("dev").name, "dev")
        self.assertIsNone(self.client.delete_environment("dev"))
        self.assertEqual(self.client.list_webhooks(), [])
        self.assertEqual(self.client.create_webhook(url="https://example.com/hook", events=["approval.required"]).id, "wh-1")
        self.assertEqual(self.client.rotate_webhook("wh-1").secret, "whsec_2")
        self.assertIsNone(self.client.delete_webhook("wh-1"))
        self.assertEqual(self.client.list_api_keys(), [])
        self.assertEqual(self.client.create_api_key(name="ci", auto_scope_days=7).auto_scope_mode, "learning")
        self.assertEqual(self.client.lock_api_key("k-1", scopes=["sandboxes:read"]).auto_scope_mode, "locked")
        self.assertEqual(self.client.relearn_api_key("k-1", window_days=7).id, "k-1")
        self.assertEqual(self.client.update_api_key_scopes("k-1", add_scopes=["sandboxes:exec"]).id, "k-1")
        self.assertIsNone(self.client.revoke_api_key("k-1"))
        active_org, orgs = self.client.list_orgs()
        self.assertEqual(active_org, "org-1")
        self.assertEqual(len(orgs), 1)
        self.assertEqual(self.client.create_org(name="Team").slug, "team")
        self.assertEqual(self.client.update_org("org-2", name="Team 2").name, "Team 2")
        self.assertEqual(self.client.set_active_org("org-2")["active_org_id"], "org-2")
        self.assertTrue(self.client.delete_org("org-2")["deleted"])
        self.assertEqual(self.client.list_github_actions_integrations(), [])
        self.assertEqual(self.client.list_all_gha_jobs(limit=10, offset=0), [])
        self.assertEqual(self.client.get_gha_job_detail("job-1")["status"], "completed")
        plans = self.client.get_billing_plans()
        self.assertEqual(plans.current_plan, "indie")
        self.assertEqual(plans.plans[0].included_credits_usd, 20)
        self.assertEqual(plans.plans[0].max_stored_sandboxes, 50)
        self.assertEqual(plans.plans[0].max_active_vcpus, 16)
        self.assertEqual(plans.plans[0].max_volume_total_gib, 60)
        self.assertEqual(plans.plans[0].max_forensic_storage_mib, 51200)
        self.assertEqual(plans.plans[0].max_debug_artifacts, 10)
        self.assertEqual(plans.plans[0].max_vcr_cassettes, 250)
        self.assertEqual(plans.plans[0].max_sleeping_storage_mib, 512000)
        self.assertFalse(plans.plans[0].shared_slack_support)
        bal = self.client.get_balance()
        self.assertEqual(bal.plan_tier, "indie")
        self.assertEqual(bal.max_concurrent_sandboxes, 16)
        self.assertEqual(bal.max_active_vcpus, 16)
        self.assertEqual(bal.max_stored_sandboxes, 50)
        self.assertEqual(bal.stored_sandboxes, 2)
        self.assertEqual(bal.forensic_storage_mib, 64)
        self.assertEqual(bal.vcr_cassettes_count, 3)

    def test_oauth_billing_prompt_github_app_and_canonical_parity(self) -> None:
        from pathlib import Path
        import re
        from unittest.mock import patch

        recorded: list[tuple[str, str]] = []

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            auth: bool = True,
            raw_bytes: bool = False,
            expect_empty: bool = False,
            timeout: float | None = None,
        ) -> Any:
            recorded.append((method, path))
            if path == "/sandboxes/sbx-1/prompt":
                return b'event: done\ndata: {"ok":true}\n\n'
            if path == "/auth/me":
                return {"authenticated": True, "auth_kind": "api_key"}
            if path == "/billing/checkout":
                return {"checkout_url": "https://checkout.stripe.com/s_1", "session_id": "cs_1"}
            if path == "/billing/portal":
                return {"portal_url": "https://billing.stripe.com/p_1"}
            if path == "/environments":
                return {"name": "ci-env"}
            if path == "/oauth/grants":
                return {
                    "grants": [
                        {
                            "id": "og-1",
                            "client_id": "r0_cid_1",
                            "client_name": "Claude Desktop",
                            "user_email": "dev@ring0.run",
                            "org_id": "org-1",
                            "scopes": ["sandboxes:read"],
                            "resource": "https://api.ring0.run/mcp",
                            "created_at_unix": 1700000000,
                        }
                    ]
                }
            if path == "/oauth/grants/og-1":
                return {"revoked": True, "id": "og-1", "client_name": "Claude Desktop"}
            if path == "/integrations/github-app/status":
                return {"configured": True, "installations": []}
            if path == "/integrations/github-app/installations/42/repos":
                return {"installation_id": 42, "repositories": []}
            if path == "/integrations/github-app/installations/link":
                return {"id": "gha-1", "name": "App Link"}
            return {}

        with patch.object(self.client, "_request", side_effect=fake_request):
            self.assertTrue(self.client.get_me()["authenticated"])
            self.assertEqual(
                self.client.create_billing_checkout(plan="pro").url,
                "https://checkout.stripe.com/s_1",
            )
            self.assertEqual(
                self.client.create_billing_portal(return_url="https://ring0.run/console").url,
                "https://billing.stripe.com/p_1",
            )
            self.assertIn("event: done", self.client.prompt_sandbox("sbx-1", "hi", agent="echo"))
            self.assertEqual(self.client.create_environment("ci-env").name, "ci-env")
            grants = self.client.list_oauth_grants()
            self.assertEqual(len(grants), 1)
            self.assertEqual(grants[0].client_name, "Claude Desktop")
            self.assertTrue(self.client.revoke_oauth_grant("og-1").revoked)
            self.assertTrue(self.client.get_github_app_status()["configured"])
            self.assertEqual(self.client.list_github_app_installation_repos(42)["installation_id"], 42)
            self.assertEqual(self.client.link_github_app_installation(42)["id"], "gha-1")

        self.assertIn(("GET", "/oauth/grants"), recorded)
        self.assertIn(("DELETE", "/oauth/grants/og-1"), recorded)
        self.assertIn(("POST", "/sandboxes/sbx-1/prompt"), recorded)

        # Automated monorepo parity gate against contracts/mcp/tools.json
        pkg_root = Path(__file__).resolve().parent.parent
        catalog_path = pkg_root.parent.parent / "contracts" / "mcp" / "tools.json"
        if catalog_path.exists():
            client_src = (pkg_root / "ring0_sdk" / "client.py").read_text("utf-8")
            catalog = json.loads(catalog_path.read_text("utf-8"))

            def normalize(raw: str) -> str:
                clean = re.sub(r"\{[^}]+\}", "{}", raw).split("?")[0]
                if clean.startswith("/api/v1") or clean.startswith("/.well-known"):
                    return clean
                return "/api/v1" + (clean if clean.startswith("/") else "/" + clean)

            py_ops = {
                (m, normalize(p))
                for m, p in re.findall(
                    r'self\._request\w*\(\s*"([A-Z]+)"\s*,\s*f?"([^"]+)"', client_src
                )
            }
            missing = []
            for tool in catalog["tools"]:
                op = (tool["http"]["method"], normalize(tool["http"]["path"]))
                if op not in py_ops:
                    missing.append(f"{tool['name']} ({op[0]} {op[1]})")
            self.assertEqual(
                len(catalog["tools"]),
                231,
                f"expected 231 canonical MCP tools in contracts/mcp/tools.json, got {len(catalog['tools'])}",
            )
            self.assertEqual(
                missing,
                [],
                f"Python SDK is missing canonical API operations: {', '.join(missing)}",
            )

    def test_wave1_and_wave2_debug_doom_loop_checkpoints_and_vcr(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []
        sample_trace = {
            "ts_unix": 1700000100,
            "proto": "https",
            "action": "allow",
            "domain": "api.anthropic.com",
            "method": "POST",
            "path": "/v1/messages",
            "status_code": 200,
            "duration_ms": 640,
            "rule_id": "anthropic-key",
        }
        sample_dl_status = {
            "enabled": True,
            "triggered": False,
            "estimated_spend_usd": 0.42,
            "total_input_tokens": 12000,
            "total_output_tokens": 3400,
            "consecutive_error_count": 0,
            "stalled_turns": 0,
            "turn_seq": 3,
            "action": "hibernate",
        }
        sample_sbx = _sample_sandbox(
            id="sbx-w12",
            name="agent-w12",
            rewind_buffer_size=4,
            auto_checkpoint_on_exec=True,
            doom_loop_status=sample_dl_status,
        )
        sample_artifact = {
            "id": "dbg-01",
            "org_id": "org-1",
            "receipt_id": "rcpt-dbg-01",
            "sandbox_id": "sbx-w12",
            "node_id": "ny2-01",
            "includes_ram": True,
            "size_mib": 512,
            "vcpus": 2,
            "memory_mib": 4096,
            "disk_gib": 20,
            "nested_kvm": False,
            "failure_reason": "pytest failed",
            "exit_code": 1,
            "recent_egress_trace": [sample_trace],
            "expires_at_unix": 1700172800,
            "expired": False,
            "console_url": "https://ring0.run/console/receipts?receipt=rcpt-dbg-01",
            "debug_cli": "ring0 debug rcpt-dbg-01",
            "created_at": "2026-12-08T00:00:00Z",
        }
        sample_receipt = {
            "id": "rcpt-dbg-01",
            "org_id": "org-1",
            "sandbox_id": "sbx-w12",
            "trigger": "debug_freeze",
            "key_id": "r0-ed25519-py",
            "payload_sha256": "deadbeef",
            "issued_at": "2026-12-08T00:00:00Z",
            "envelope": {
                "payloadType": "application/vnd.ring0.receipt+json",
                "payload": "e30=",
                "signatures": [],
            },
            "receipt": {
                "receipt_id": "rcpt-dbg-01",
                "sandbox_id": "sbx-w12",
                "debug_artifact": {
                    "artifact_id": "dbg-01",
                    "node_id": "ny2-01",
                    "includes_ram": True,
                    "size_mib": 512,
                    "failure_reason": "pytest failed",
                    "exit_code": 1,
                    "expires_at_unix": 1700172800,
                    "console_url": "https://ring0.run/console/receipts?receipt=rcpt-dbg-01",
                    "debug_cli": "ring0 debug rcpt-dbg-01",
                    "recent_egress_trace": [sample_trace],
                },
            },
        }
        sample_ckpt = {
            "id": "ckpt-01",
            "org_id": "org-1",
            "sandbox_id": "sbx-w12",
            "step_index": 1,
            "trigger": "manual",
            "label": "before-refactor",
            "includes_ram": True,
            "size_mib": 128,
            "zfs_snapshot_name": "tank/sbx-w12@ckpt-01",
            "created_at": "2026-12-08T00:00:00Z",
            "created_at_unix": 1700000050,
        }
        sample_entry = {
            "seq": 1,
            "match_key": "GET:api.example.com:/v1/items:",
            "method": "GET",
            "host": "api.example.com",
            "path": "/v1/items",
            "query": "",
            "request_body_sha256": "",
            "status_code": 200,
            "status_reason": "OK",
            "response_headers": [["content-type", "application/json"]],
            "response_body_b64": "W10=",
            "recorded_at_unix": 1700000060,
            "latency_ms": 42,
        }
        sample_cas_summary = {
            "id": "cas-01",
            "org_id": "org-1",
            "name": "eval-suite-v1",
            "description": "Deterministic eval fixture",
            "source_sandbox_id": "sbx-w12",
            "domains": ["api.example.com"],
            "entry_count": 1,
            "size_bytes": 256,
            "created_at": "2026-12-08T00:00:00Z",
            "updated_at": "2026-12-08T00:00:00Z",
        }
        sample_cas_detail = {**sample_cas_summary, "entries": [sample_entry]}

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            auth: bool = True,
            raw_bytes: bool = False,
            expect_empty: bool = False,
            timeout: float | None = None,
        ) -> Any:
            calls.append({"method": method, "path": path, "body": body})
            if method == "POST" and path == "/sandboxes":
                return sample_sbx
            if method == "POST" and path == "/sandboxes/sbx-w12/fork":
                return {**sample_sbx, "id": "sbx-w12-fork", "name": "fork-from-ckpt"}
            if method == "POST" and path == "/sandboxes/sbx-w12/race":
                return {
                    "race": {
                        "id": "race-w12",
                        "org_id": "org-1",
                        "source_sandbox_id": "sbx-w12",
                        "status": "running",
                        "budget_group_id": "bg-w12",
                        "branch_ids": ["sbx-r1", "sbx-r2"],
                    },
                    "branches": [sample_sbx],
                    "total_compute_cost_usd": 0.0,
                }
            if method == "POST" and path == "/sandboxes/sbx-w12/runs":
                return {
                    "run_id": "run-w12",
                    "sandbox_id": "sbx-w12",
                    "cmd": "pytest",
                    "cwd": "/workspace",
                    "state": "exited",
                    "exit_code": 1,
                    "started_at_unix": 1700000000,
                    "finished_at_unix": 1700000005,
                    "duration_ms": 5000,
                    "total_bytes": 120,
                    "retained_from_offset": 0,
                    "truncated": False,
                    "error": None,
                    "output_retention_bytes": 16777216,
                    "output_retention_secs": 86400,
                    "freeze_on_failure": True,
                    "freeze_ttl_hours": 72,
                    "debug_receipt_id": "rcpt-dbg-01",
                    "debug_artifact_id": "dbg-01",
                }
            if method == "GET" and path == "/sandboxes/sbx-w12/network-policy/observations":
                return {
                    "sandbox_id": "sbx-w12",
                    "outbound": "allow",
                    "auto_locked": False,
                    "allow_domains": ["api.anthropic.com"],
                    "observed_domains": [],
                    "blocked_domains": [],
                    "suggested_wildcards": [],
                    "recent_egress_trace": [sample_trace],
                    "doom_loop_status": sample_dl_status,
                    "vcr_status": {
                        "mode": "record",
                        "cassette_id": "cas-01",
                        "loaded_entries": 0,
                        "recorded_entries": 1,
                        "replay_hits": 0,
                        "replay_misses": 0,
                    },
                }
            if method == "POST" and path == "/integrations/github-actions":
                return {"id": "gha-w12", "freeze_on_failure": True, "freeze_ttl_hours": 24}
            if method == "PATCH" and path == "/integrations/github-actions/gha-w12":
                return {"id": "gha-w12", "freeze_on_failure": False, "freeze_ttl_hours": 48}
            if method == "POST" and path == "/sandboxes/sbx-w12/freeze-debug":
                return {"artifact": sample_artifact, "receipt": sample_receipt}
            if method == "POST" and path == "/receipts/rcpt-dbg-01/debug-fork":
                return {
                    "sandbox": {**sample_sbx, "id": "sbx-debug-1", "name": "debug-session"},
                    "artifact_id": "dbg-01",
                    "receipt_id": "rcpt-dbg-01",
                    "fork_ms": 185,
                }
            if method == "GET" and path == "/debug-artifacts":
                return {"debug_artifacts": [sample_artifact]}
            if method == "DELETE" and path == "/debug-artifacts/dbg-01":
                return None
            if method == "POST" and path == "/sandboxes/sbx-w12/doom-loop/reset":
                return {"sandbox_id": "sbx-w12", "reset": True}
            if method == "POST" and path == "/sandboxes/sbx-w12/checkpoints":
                return {"checkpoint": sample_ckpt, "capture_ms": 48, "evicted_checkpoint_ids": []}
            if method == "GET" and path == "/sandboxes/sbx-w12/checkpoints":
                return {
                    "sandbox_id": "sbx-w12",
                    "rewind_buffer_size": 4,
                    "auto_checkpoint_on_exec": True,
                    "checkpoints": [sample_ckpt],
                }
            if method == "POST" and path == "/sandboxes/sbx-w12/rewind":
                is_fork = isinstance(body, dict) and bool(body.get("fork_name"))
                return {
                    "mode": "fork" if is_fork else "in_place",
                    "sandbox": {**sample_sbx, "id": "sbx-branch-1", "name": body["fork_name"]}
                    if is_fork
                    else sample_sbx,
                    "rewound_to_checkpoint_id": "ckpt-01",
                    "rewind_ms": 63,
                    "pruned_newer_checkpoint_ids": [] if is_fork else ["ckpt-02"],
                }
            if method == "DELETE" and path == "/sandboxes/sbx-w12/checkpoints/ckpt-01":
                return None
            if method == "GET" and path == "/cassettes":
                return {"cassettes": [sample_cas_summary]}
            if method == "POST" and path == "/cassettes":
                return sample_cas_detail
            if method == "GET" and path == "/cassettes/cas-01":
                return sample_cas_detail
            if method == "DELETE" and path == "/cassettes/cas-01":
                return None
            if method == "POST" and path == "/sandboxes/sbx-w12/vcr/flush":
                return {
                    "sandbox_id": "sbx-w12",
                    "cassette_id": "cas-01",
                    "flushed_entries": 1,
                    "total_entries": 1,
                }
            raise AssertionError(f"Unexpected request: {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            # Extended existing methods & dataclasses
            pol = NetworkPolicy(
                outbound="allow",
                allow_domains=["api.anthropic.com", "api.example.com"],
                doom_loop_guard=DoomLoopGuard(
                    enabled=True,
                    max_spend_usd=5.0,
                    max_repeated_errors=4,
                    action="hibernate",
                    freeze_debug_artifact=True,
                ),
                vcr=EgressVcrPolicy(
                    mode="record",
                    cassette_id="cas-01",
                    domains=["api.example.com"],
                    on_miss="fail",
                ),
            )
            sbx = self.client.create_sandbox(
                name="agent-w12",
                network_policy=pol,
                rewind_buffer_size=4,
                auto_checkpoint_on_exec=True,
            )
            self.assertEqual(sbx.rewind_buffer_size, 4)
            self.assertTrue(sbx.auto_checkpoint_on_exec)
            self.assertIsInstance(sbx.doom_loop_status, DoomLoopStatus)
            assert sbx.doom_loop_status is not None
            self.assertEqual(sbx.doom_loop_status.turn_seq, 3)
            self.assertEqual(calls[-1]["body"]["rewind_buffer_size"], 4)
            self.assertTrue(calls[-1]["body"]["auto_checkpoint_on_exec"])
            self.assertTrue(calls[-1]["body"]["network_policy"]["doom_loop_guard"]["enabled"])
            self.assertEqual(calls[-1]["body"]["network_policy"]["vcr"]["mode"], "record")

            self.client.fork_sandbox("sbx-w12", name="fork-from-ckpt", from_checkpoint_id="ckpt-01")
            self.assertEqual(calls[-1]["body"]["from_checkpoint_id"], "ckpt-01")

            self.client.start_race("sbx-w12", count=2, from_checkpoint_id="ckpt-01")
            self.assertEqual(calls[-1]["body"]["from_checkpoint_id"], "ckpt-01")

            run = self.client.start_run(
                "sbx-w12", "pytest", freeze_on_failure=True, freeze_ttl_hours=72
            )
            self.assertTrue(run.freeze_on_failure)
            self.assertEqual(run.freeze_ttl_hours, 72)
            self.assertEqual(run.debug_receipt_id, "rcpt-dbg-01")
            self.assertEqual(run.debug_artifact_id, "dbg-01")
            self.assertTrue(calls[-1]["body"]["freeze_on_failure"])
            self.assertEqual(calls[-1]["body"]["freeze_ttl_hours"], 72)

            obs = self.client.get_network_policy_observations("sbx-w12")
            self.assertEqual(len(obs.recent_egress_trace), 1)
            self.assertIsInstance(obs.recent_egress_trace[0], ReceiptEgressTraceEntry)
            self.assertIsInstance(obs.doom_loop_status, DoomLoopStatus)
            self.assertIsInstance(obs.vcr_status, VcrStatus)
            assert obs.vcr_status is not None
            self.assertEqual(obs.vcr_status.cassette_id, "cas-01")

            self.client.create_github_actions_integration(
                {"name": "ci-freeze", "scope": "repo", "owner": "acme", "repo": "app"},
                freeze_on_failure=True,
                freeze_ttl_hours=24,
                allow_public_repos=False,
                allow_fork_prs=False,
            )
            self.assertTrue(calls[-1]["body"]["freeze_on_failure"])
            self.assertEqual(calls[-1]["body"]["freeze_ttl_hours"], 24)
            self.assertFalse(calls[-1]["body"]["allow_public_repos"])
            self.assertFalse(calls[-1]["body"]["allow_fork_prs"])

            self.client.update_github_actions_integration(
                "gha-w12",
                {},
                freeze_on_failure=False,
                freeze_ttl_hours=48,
                allow_public_repos=True,
                allow_fork_prs=True,
            )
            self.assertFalse(calls[-1]["body"]["freeze_on_failure"])
            self.assertEqual(calls[-1]["body"]["freeze_ttl_hours"], 48)
            self.assertTrue(calls[-1]["body"]["allow_public_repos"])
            self.assertTrue(calls[-1]["body"]["allow_fork_prs"])

            # 1-4: Debug artifacts & debug-fork
            frozen = self.client.freeze_debug_artifact(
                "sbx-w12", include_ram=True, reason="pytest failed", exit_code=1, ttl_hours=48
            )
            self.assertIsInstance(frozen, FreezeDebugResult)
            self.assertIsInstance(frozen.artifact, DebugArtifact)
            self.assertEqual(frozen.artifact.id, "dbg-01")
            self.assertIsInstance(frozen.receipt.debug_artifact, ReceiptDebugArtifact)
            assert frozen.receipt.debug_artifact is not None
            self.assertEqual(frozen.receipt.debug_artifact.artifact_id, "dbg-01")

            forked_dbg = self.client.debug_fork_receipt(
                "rcpt-dbg-01",
                name="debug-session",
                network_policy=NetworkPolicy(outbound="deny"),
            )
            self.assertIsInstance(forked_dbg, DebugForkResult)
            self.assertEqual(forked_dbg.sandbox.id, "sbx-debug-1")
            self.assertEqual(forked_dbg.fork_ms, 185)

            artifacts = self.client.list_debug_artifacts()
            self.assertEqual(len(artifacts), 1)
            self.assertEqual(artifacts[0].id, "dbg-01")

            self.assertIsNone(self.client.delete_debug_artifact("dbg-01"))

            # 5: Doom-loop reset
            dl_reset = self.client.reset_doom_loop("sbx-w12")
            self.assertIsInstance(dl_reset, ResetDoomLoopResult)
            self.assertTrue(dl_reset.reset)

            # 6-9: Checkpoints & rewind
            ckpt_res = self.client.create_checkpoint(
                "sbx-w12", label="before-refactor", include_ram=True, trigger="manual"
            )
            self.assertIsInstance(ckpt_res, CreateCheckpointResult)
            self.assertIsInstance(ckpt_res.checkpoint, SandboxCheckpoint)
            self.assertEqual(ckpt_res.checkpoint.id, "ckpt-01")
            self.assertEqual(ckpt_res.capture_ms, 48)

            ckpt_list = self.client.list_checkpoints("sbx-w12")
            self.assertIsInstance(ckpt_list, ListCheckpointsResult)
            self.assertEqual(ckpt_list.rewind_buffer_size, 4)
            self.assertEqual(len(ckpt_list.checkpoints), 1)

            rw_in_place = self.client.rewind_sandbox("sbx-w12", steps=1)
            self.assertIsInstance(rw_in_place, RewindResult)
            self.assertEqual(rw_in_place.mode, "in_place")
            self.assertEqual(rw_in_place.pruned_newer_checkpoint_ids, ["ckpt-02"])

            rw_fork = self.client.rewind_sandbox(
                "sbx-w12", checkpoint_id="ckpt-01", fork_name="alt-branch"
            )
            self.assertEqual(rw_fork.mode, "fork")
            self.assertEqual(rw_fork.sandbox.name, "alt-branch")

            self.assertIsNone(self.client.delete_checkpoint("sbx-w12", "ckpt-01"))

            # 10-14: VCR cassettes & flush
            entry_obj = VcrEntry(
                seq=1,
                match_key="GET:api.example.com:/v1/items:",
                method="GET",
                host="api.example.com",
                path="/v1/items",
                status_code=200,
                status_reason="OK",
                response_headers=[("content-type", "application/json")],
                response_body_b64="W10=",
            )
            cas_created = self.client.create_cassette(
                name="eval-suite-v1",
                description="Deterministic eval fixture",
                domains=["api.example.com"],
                entries=[entry_obj],
            )
            self.assertIsInstance(cas_created, EgressCassetteDetail)
            self.assertEqual(cas_created.id, "cas-01")
            self.assertEqual(len(cas_created.entries), 1)

            cassettes = self.client.list_cassettes()
            self.assertEqual(len(cassettes), 1)
            self.assertIsInstance(cassettes[0], EgressCassetteSummary)
            self.assertEqual(cassettes[0].name, "eval-suite-v1")

            cas_got = self.client.get_cassette("cas-01")
            self.assertEqual(cas_got.entries[0].status_code, 200)
            self.assertEqual(cas_got.entries[0].response_headers, [("content-type", "application/json")])

            flushed = self.client.flush_vcr("sbx-w12")
            self.assertIsInstance(flushed, FlushVcrResult)
            self.assertEqual(flushed.cassette_id, "cas-01")
            self.assertEqual(flushed.flushed_entries, 1)

            self.assertIsNone(self.client.delete_cassette("cas-01"))

        visited = {(c["method"], c["path"]) for c in calls}
        for expected in [
            ("POST", "/sandboxes/sbx-w12/freeze-debug"),
            ("POST", "/receipts/rcpt-dbg-01/debug-fork"),
            ("GET", "/debug-artifacts"),
            ("DELETE", "/debug-artifacts/dbg-01"),
            ("POST", "/sandboxes/sbx-w12/doom-loop/reset"),
            ("POST", "/sandboxes/sbx-w12/checkpoints"),
            ("GET", "/sandboxes/sbx-w12/checkpoints"),
            ("POST", "/sandboxes/sbx-w12/rewind"),
            ("DELETE", "/sandboxes/sbx-w12/checkpoints/ckpt-01"),
            ("GET", "/cassettes"),
            ("POST", "/cassettes"),
            ("GET", "/cassettes/cas-01"),
            ("DELETE", "/cassettes/cas-01"),
            ("POST", "/sandboxes/sbx-w12/vcr/flush"),
        ]:
            self.assertIn(expected, visited)

    def test_wave3_templates_slack_evals_tailscale_dlp_and_enhanced_schemas(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []
        sample_template = {
            "id": "tpl-0123456789ab",
            "org_id": "org_default",
            "slug": "my-python-agent",
            "name": "My Python Agent",
            "description": "Python 3.13 + pytest",
            "base_image": "ubuntu-24.04",
            "dockerfile": "FROM ubuntu-24.04\nRUN pip3 install pytest",
            "setup_script": "",
            "env_vars": {"APP_ENV": "eval"},
            "latest_version": 1,
            "latest_snapshot_id": "snap-tpl-1",
            "r2_sandbox_id": "bld-01",
            "r2_snapshot_name": "snap-tpl-1",
            "build_status": "ready",
            "build_log": "installed pytest",
            "build_error": None,
            "warm_pool_size": 1,
            "warm_pool_tier": "small",
            "versions": [
                {
                    "version": 1,
                    "snapshot_id": "snap-tpl-1",
                    "delta_mib": 64,
                    "created_at": "2026-04-01T00:00:00Z",
                }
            ],
            "created_at": "2026-04-01T00:00:00Z",
            "updated_at": "2026-04-01T00:00:00Z",
        }
        sample_official = {
            "id": "official-ubuntu-24.04",
            "slug": "ubuntu-24.04",
            "name": "Ubuntu 24.04 LTS",
            "description": "Default golden image",
            "base_image": "ubuntu-24.04",
            "official": True,
            "is_default": True,
            "default_size": "default",
            "tags": ["default", "ubuntu"],
        }
        sample_slack = {
            "integration": {
                "configured": True,
                "enabled": True,
                "channel_id": "C0123456789",
                "workspace_name": "Ring0 Ops",
                "bot_token_preview": "xoxb-***1234",
                "signing_secret_preview": "abcd***wxyz",
                "last_notified_at": "2026-04-01T00:05:00Z",
                "last_error": None,
                "created_at": "2026-04-01T00:00:00Z",
                "updated_at": "2026-04-01T00:05:00Z",
            },
            "interact_url": "https://api.ring0.run/api/v1/integrations/slack-approvals/interact",
        }
        sample_eval = {
            "id": "eval-0123456789ab",
            "org_id": "org_default",
            "name": "swe-smoke",
            "status": "completed",
            "config": {
                "size": "small",
                "region": "us-east",
                "template": "my-python-agent@v1",
                "volumes": [{"volume": "vol-dlp-1", "mount_path": "/data", "read_only": True}],
                "cassette_id": "cas-01",
                "vcr_on_miss": "fail",
                "max_llm_spend_usd": 2.5,
                "max_concurrency": 4,
                "timeout_secs": 300,
                "freeze_on_failure": True,
            },
            "tasks": [
                {
                    "id": "task-1",
                    "name": "unit-check",
                    "command": "pytest -q",
                    "grade_command": "test -f passed.txt",
                    "status": "passed",
                    "sandbox_id": "sbx-eval-01",
                    "exit_code": 0,
                    "grade_exit_code": 0,
                    "duration_ms": 1450,
                    "stdout_tail": "1 passed\n",
                    "stderr_tail": "",
                    "compute_cost_usd": 0.0002,
                    "llm_spend_usd": 0.041,
                    "receipt_id": "rcpt-eval-1",
                    "started_at": "2026-04-01T00:00:01Z",
                    "finished_at": "2026-04-01T00:00:02Z",
                }
            ],
            "summary": {
                "total_tasks": 1,
                "completed_tasks": 1,
                "passed_tasks": 1,
                "failed_tasks": 0,
                "cancelled_tasks": 0,
                "pass_rate": 1.0,
                "total_compute_cost_usd": 0.0002,
                "total_llm_spend_usd": 0.041,
                "total_duration_ms": 1450,
            },
            "created_at": "2026-04-01T00:00:00Z",
            "updated_at": "2026-04-01T00:00:02Z",
            "finished_at": "2026-04-01T00:00:02Z",
        }
        sample_ts = {
            "vlan_id": "vlan-1",
            "vlan_slug": "prod-mesh",
            "vlan_cidr": "10.200.1.0/24",
            "vni": 10001,
            "configured": True,
            "config": {
                "enabled": True,
                "hostname": "ring0-prod-mesh",
                "auth_key_preview": "tskey-***9999",
                "advertise_vlan_routes": True,
                "accept_tailnet_routes": True,
                "allowed_tailnet_cidrs": ["100.64.0.0/10"],
                "node_id": "ny2-epyc-01",
                "updated_at": "2026-04-01T00:00:00Z",
            },
            "status": {
                "vlan_id": "vlan-1",
                "state": "connected",
                "tailscale_ip": "100.64.12.34",
                "hostname": "ring0-prod-mesh",
                "advertise_vlan_routes": True,
                "accept_tailnet_routes": True,
                "allowed_tailnet_cidrs": ["100.64.0.0/10"],
                "advertised_routes": ["10.200.1.0/24"],
                "peer_count": 3,
                "tailscaled_available": True,
            },
            "failed_sync_sandbox_ids": [],
        }
        sample_vol = {
            "id": "vol-dlp-1",
            "org_id": "org_default",
            "name": "Customer Exports",
            "slug": "customer-exports",
            "node_id": "ny2-epyc-01",
            "region": "us-east",
            "size_gib": 20,
            "latest_revision": "v1",
            "revisions": [{"revision": "v1", "created_at": "2026-04-01T00:00:00Z"}],
            "tainted": True,
            "dlp_action": "block",
            "dlp_detect_pii": True,
            "dlp_exempt_domains": ["api.internal.example"],
            "dlp_canary_count": 1,
            "dlp_shingle_count": 128,
            "created_at": "2026-04-01T00:00:00Z",
            "updated_at": "2026-04-01T00:01:00Z",
        }

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            auth: bool = True,
            timeout: float | None = None,
            expect_empty: bool = False,
        ) -> Any:
            calls.append({"method": method, "path": path, "body": body, "query": query})
            if method == "POST" and path == "/sandboxes":
                return {
                    "id": "sbx-w3-1",
                    "name": (body or {}).get("name", "sbx-w3-1"),
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "created_at": "2026-04-01T00:00:00Z",
                }
            if method == "POST" and path == "/sandboxes/sbx-w3-1/race":
                return {
                    "race": {
                        "id": "race-w3-1",
                        "org_id": "org_default",
                        "source_sandbox_id": "sbx-w3-1",
                        "status": "running",
                        "budget_group_id": "bg-w3-1",
                        "max_llm_spend_usd": (body or {}).get("max_llm_spend_usd"),
                        "branch_ids": ["sbx-b1", "sbx-b2"],
                    },
                    "branches": [],
                    "total_compute_cost_usd": 0.0,
                }
            if method == "DELETE" and path == "/races/race-w3-1":
                if (query or {}).get("purge") == "true":
                    return {
                        "race": {
                            "id": "race-w3-1",
                            "org_id": "org_default",
                            "source_sandbox_id": "sbx-w3-1",
                            "status": "cancelled",
                            "budget_group_id": "bg-w3-1",
                            "branch_ids": ["sbx-b1", "sbx-b2"],
                        },
                        "race_id": "race-w3-1",
                        "deleted": True,
                        "purged": True,
                        "reaped_sandbox_ids": ["sbx-b1", "sbx-b2"],
                        "failed_reap_sandbox_ids": [],
                    }
                return {
                    "deleted": True,
                    "race_id": "race-w3-1",
                    "previous_status": "promoted",
                }
            if method == "GET" and path == "/sandboxes/sbx-w3-1/network-policy/observations":
                return {
                    "sandbox_id": "sbx-w3-1",
                    "outbound": "allow",
                    "auto_locked": False,
                    "allow_domains": ["api.anthropic.com"],
                    "observed_domains": [],
                    "blocked_domains": [],
                    "suggested_wildcards": [],
                    "doom_loop_status": {
                        "enabled": True,
                        "triggered": False,
                        "estimated_spend_usd": 0.42,
                        "group_estimated_spend_usd": 1.25,
                        "total_input_tokens": 12000,
                        "total_output_tokens": 3000,
                        "total_cache_read_tokens": 4500,
                        "consecutive_error_count": 0,
                        "stalled_turns": 0,
                        "turn_seq": 3,
                        "action": "hibernate",
                        "by_model": [
                            {
                                "model": "claude-sonnet-4-6",
                                "turns": 3,
                                "input_tokens": 12000,
                                "output_tokens": 3000,
                                "cache_read_tokens": 4500,
                                "estimated_spend_usd": 0.42,
                            }
                        ],
                    },
                    "dlp_status": {
                        "enabled": True,
                        "indexed_shingles": 128,
                        "canary_count": 1,
                        "tier1_blocks": 1,
                        "tier2_blocks": 0,
                        "approval_holds": 2,
                        "last_blocked_reason": "canary_match",
                        "last_blocked_unix": 1700000200,
                    },
                }
            if method == "GET" and path == "/receipts/rcpt-w3-1":
                return {
                    "id": "rcpt-w3-1",
                    "org_id": "org_default",
                    "sandbox_id": "sbx-w3-1",
                    "trigger": "stop",
                    "key_id": "r0-ed25519-abc123",
                    "payload_sha256": "deadbeef",
                    "issued_at": "2026-04-01T00:00:00Z",
                    "envelope": {"payloadType": "application/vnd.ring0.execution-receipt+json;v=1", "payload": "", "signatures": []},
                    "receipt": {
                        "llm_spend_usd": 0.42,
                        "llm_input_tokens": 12000,
                        "llm_output_tokens": 3000,
                        "llm_cache_read_tokens": 4500,
                    },
                }
            if method == "GET" and path == "/stacks/stk-mh-1":
                return {
                    "stack": {
                        "id": "stk-mh-1",
                        "org_id": "org_default",
                        "name": "distributed-stack",
                        "vlan_id": "vlan-1",
                        "node_id": "ny2-epyc-01",
                        "members": [
                            {"service_name": "api", "sandbox_id": "sbx-a", "node_id": "ny2-epyc-01"},
                            {"service_name": "db", "sandbox_id": "sbx-b", "node_id": "ny2-epyc-02"},
                        ],
                    },
                    "node_ids": ["ny2-epyc-01", "ny2-epyc-02"],
                    "multi_host": True,
                    "members": [
                        {"service_name": "api", "internal_hostname": "api.internal", "sandbox_id": "sbx-a", "node_id": "ny2-epyc-01"},
                        {"service_name": "db", "internal_hostname": "db.internal", "sandbox_id": "sbx-b", "node_id": "ny2-epyc-02"},
                    ],
                }
            if method == "POST" and path == "/volumes":
                return sample_vol
            if method == "PATCH" and path == "/volumes/vol-dlp-1":
                return {**sample_vol, "dlp_action": (body or {}).get("dlp_action", "block")}
            if method == "GET" and path == "/vlans/vlan-1/tailscale":
                return sample_ts
            if method == "PUT" and path == "/vlans/vlan-1/tailscale":
                return sample_ts
            if method == "DELETE" and path == "/vlans/vlan-1/tailscale":
                return {
                    "disconnected": True,
                    "vlan_id": "vlan-1",
                    "vlan_slug": "prod-mesh",
                    "status": {**sample_ts["status"], "state": "disconnected"},
                    "failed_sync_sandbox_ids": [],
                }
            if method == "GET" and path == "/templates":
                return {"templates": [sample_template], "official_templates": [sample_official]}
            if method == "POST" and path == "/templates":
                return {"template": sample_template}
            if method == "GET" and path == "/templates/my-python-agent":
                return {"template": sample_template, "official": False}
            if method == "GET" and path == "/templates/ubuntu-24.04":
                return {"template": sample_official, "official": True}
            if method == "PATCH" and path == "/templates/tpl-0123456789ab":
                return {"template": {**sample_template, "warm_pool_size": (body or {}).get("warm_pool_size", 2)}}
            if method == "POST" and path == "/templates/tpl-0123456789ab/build":
                return {"template": {**sample_template, "latest_version": 2}}
            if method == "DELETE" and path == "/templates/tpl-0123456789ab":
                return {"deleted": True, "template_id": "tpl-0123456789ab", "slug": "my-python-agent"}
            if method == "GET" and path == "/integrations/slack-approvals":
                return sample_slack
            if method == "PUT" and path == "/integrations/slack-approvals":
                return sample_slack
            if method == "POST" and path == "/integrations/slack-approvals/test":
                return {"ok": True, "channel_id": "C0123456789"}
            if method == "DELETE" and path == "/integrations/slack-approvals":
                return {"deleted": True}
            if method == "GET" and path == "/evals":
                return {"evals": [sample_eval]}
            if method == "POST" and path == "/evals":
                return {"eval": sample_eval}
            if method == "GET" and path == "/evals/eval-0123456789ab":
                return {"eval": sample_eval}
            if method == "DELETE" and path == "/evals/eval-0123456789ab":
                return {"deleted": True, "eval_id": "eval-0123456789ab"}
            raise AssertionError(f"unexpected {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            # Enhanced create_sandbox, start_race, cancel_race, observations, receipt, stack
            self.client.create_sandbox(
                name="w3-worker",
                template="my-python-agent@v1",
                max_llm_spend_usd=5.0,
                network_policy=NetworkPolicy(
                    outbound="allow",
                    dlp=EgressDlpPolicy(enabled=True, action="block", detect_pii=True),
                ),
            )
            self.assertEqual(calls[-1]["body"]["template"], "my-python-agent@v1")
            self.assertEqual(calls[-1]["body"]["max_llm_spend_usd"], 5.0)
            self.assertEqual(calls[-1]["body"]["network_policy"]["dlp"]["action"], "block")

            race_view = self.client.start_race("sbx-w3-1", count=2, max_llm_spend_usd=10.0)
            self.assertAlmostEqual(race_view.race.max_llm_spend_usd or 0.0, 10.0)

            purged = self.client.cancel_race("race-w3-1", purge=True)
            self.assertTrue(purged.purged)
            self.assertTrue(purged.deleted)
            self.assertEqual(calls[-1]["query"], {"purge": "true"})

            deleted_fin = self.client.cancel_race("race-w3-1")
            self.assertIsNone(deleted_fin.race)
            self.assertTrue(deleted_fin.deleted)
            self.assertEqual(deleted_fin.previous_status, "promoted")

            obs = self.client.get_network_policy_observations("sbx-w3-1")
            self.assertIsInstance(obs.doom_loop_status, DoomLoopStatus)
            assert obs.doom_loop_status is not None
            self.assertAlmostEqual(obs.doom_loop_status.group_estimated_spend_usd, 1.25)
            self.assertEqual(obs.doom_loop_status.total_cache_read_tokens, 4500)
            self.assertIsInstance(obs.doom_loop_status.by_model[0], LlmModelUsage)
            self.assertEqual(obs.doom_loop_status.by_model[0].model, "claude-sonnet-4-6")
            self.assertIsInstance(obs.dlp_status, DlpStatus)
            assert obs.dlp_status is not None
            self.assertTrue(obs.dlp_status.enabled)
            self.assertEqual(obs.dlp_status.approval_holds, 2)

            rcpt = self.client.get_receipt("rcpt-w3-1")
            self.assertAlmostEqual(rcpt.llm_spend_usd or 0.0, 0.42)
            self.assertEqual(rcpt.llm_input_tokens, 12000)
            self.assertEqual(rcpt.llm_output_tokens, 3000)
            self.assertEqual(rcpt.llm_cache_read_tokens, 4500)

            mh_stack = self.client.get_stack("stk-mh-1")
            self.assertEqual(mh_stack.node_ids, ["ny2-epyc-01", "ny2-epyc-02"])
            self.assertTrue(mh_stack.multi_host)
            self.assertEqual(mh_stack.members[1].node_id, "ny2-epyc-02")

            # Volumes + DLP
            vol = self.client.create_volume(
                name="Customer Exports",
                size_gib=20,
                tainted=True,
                dlp_action="block",
                dlp_detect_pii=True,
                dlp_exempt_domains=["api.internal.example"],
                dlp_canaries=["CANARY-SECRET-123"],
            )
            self.assertTrue(vol.tainted)
            self.assertEqual(vol.dlp_canary_count, 1)

            vol_upd = self.client.update_volume("vol-dlp-1", dlp_action="approval_hold", reindex=True)
            self.assertEqual(vol_upd.dlp_action, "approval_hold")
            self.assertTrue(calls[-1]["body"]["reindex"])

            # VLAN Tailscale
            ts_get = self.client.get_vlan_tailscale("vlan-1")
            self.assertIsInstance(ts_get, VlanTailscaleResult)
            assert ts_get.status is not None
            self.assertEqual(ts_get.status.tailscale_ip, "100.64.12.34")

            ts_put = self.client.configure_vlan_tailscale(
                "vlan-1",
                auth_key="tskey-auth-example-123456",
                hostname="ring0-prod-mesh",
                advertise_vlan_routes=True,
                accept_tailnet_routes=True,
                allowed_tailnet_cidrs=["100.64.0.0/10"],
            )
            self.assertTrue(ts_put.configured)

            ts_del = self.client.disconnect_vlan_tailscale("vlan-1")
            self.assertIsInstance(ts_del, DisconnectVlanTailscaleResult)
            self.assertTrue(ts_del.disconnected)

            # Templates
            tpl_list = self.client.list_templates()
            self.assertIsInstance(tpl_list, ListTemplatesResult)
            self.assertEqual(len(tpl_list.templates), 1)
            self.assertEqual(len(tpl_list.official_templates), 1)

            tpl_created = self.client.create_template(
                name="My Python Agent",
                dockerfile="FROM ubuntu-24.04\nRUN pip3 install pytest",
                warm_pool_size=1,
                warm_pool_tier="small",
                build=True,
            )
            self.assertIsInstance(tpl_created, TemplateRecord)
            self.assertEqual(tpl_created.id, "tpl-0123456789ab")

            tpl_got = self.client.get_template("my-python-agent")
            self.assertIsInstance(tpl_got, GetTemplateResult)
            self.assertFalse(tpl_got.official)
            self.assertIsInstance(tpl_got.template, TemplateRecord)

            tpl_off = self.client.get_template("ubuntu-24.04")
            self.assertTrue(tpl_off.official)
            self.assertIsInstance(tpl_off.template, OfficialTemplateView)

            tpl_upd = self.client.update_template("tpl-0123456789ab", warm_pool_size=2)
            self.assertEqual(tpl_upd.warm_pool_size, 2)

            tpl_built = self.client.build_template("tpl-0123456789ab", build_async=False)
            self.assertEqual(tpl_built.latest_version, 2)

            tpl_del = self.client.delete_template("tpl-0123456789ab")
            self.assertTrue(tpl_del["deleted"])

            # Slack Approvals
            slack_get = self.client.get_slack_approvals()
            self.assertIsInstance(slack_get, SlackApprovalsResult)
            self.assertTrue(slack_get.integration.enabled)

            slack_put = self.client.configure_slack_approvals(
                enabled=True,
                channel_id="C0123456789",
                workspace_name="Ring0 Ops",
                bot_token="xoxb-test-token-1234",
                signing_secret="secret-signing-key-1234",
            )
            self.assertTrue(slack_put.interact_url.endswith("/integrations/slack-approvals/interact"))

            slack_test = self.client.test_slack_approvals()
            self.assertIsInstance(slack_test, TestSlackApprovalsResult)
            self.assertTrue(slack_test.ok)

            slack_del = self.client.delete_slack_approvals()
            self.assertTrue(slack_del["deleted"])

            # Batch Evals
            ev_created = self.client.create_eval(
                name="swe-smoke",
                template="my-python-agent@v1",
                max_concurrency=4,
                max_llm_spend_usd=2.5,
                freeze_on_failure=True,
                tasks=[EvalTaskInput(id="task-1", command="pytest -q", grade_command="test -f passed.txt")],
            )
            self.assertIsInstance(ev_created, EvalRunRecord)
            self.assertEqual(ev_created.summary.pass_rate, 1.0)

            ev_list = self.client.list_evals()
            self.assertEqual(len(ev_list), 1)

            ev_got = self.client.get_eval("eval-0123456789ab")
            self.assertEqual(ev_got.tasks[0].receipt_id, "rcpt-eval-1")

            ev_del = self.client.delete_eval("eval-0123456789ab")
            self.assertTrue(ev_del["deleted"])

        visited = {(c["method"], c["path"]) for c in calls}
        for expected in [
            ("GET", "/evals"),
            ("POST", "/evals"),
            ("GET", "/evals/eval-0123456789ab"),
            ("DELETE", "/evals/eval-0123456789ab"),
            ("GET", "/integrations/slack-approvals"),
            ("PUT", "/integrations/slack-approvals"),
            ("DELETE", "/integrations/slack-approvals"),
            ("POST", "/integrations/slack-approvals/test"),
            ("GET", "/templates"),
            ("POST", "/templates"),
            ("GET", "/templates/my-python-agent"),
            ("PATCH", "/templates/tpl-0123456789ab"),
            ("DELETE", "/templates/tpl-0123456789ab"),
            ("POST", "/templates/tpl-0123456789ab/build"),
            ("GET", "/vlans/vlan-1/tailscale"),
            ("PUT", "/vlans/vlan-1/tailscale"),
            ("DELETE", "/vlans/vlan-1/tailscale"),
            ("PATCH", "/volumes/vol-dlp-1"),
        ]:
            self.assertIn(expected, visited)

    def test_rejects_path_traversal_and_invalid_path_segments(self) -> None:
        from ring0_sdk.client import _validate_path_segment

        for valid in ["sbx-123", "ubuntu-24.04", "PROD_API_KEY", "my-template@v2"]:
            self.assertEqual(_validate_path_segment(valid, "id"), valid)

        bad_segments = [
            "",
            "   ",
            ".",
            "..",
            " .. ",
            "../secrets/PROD",
            "sbx/evil",
            "sbx\\evil",
            "sbx\x00id",
            "sbx\nid",
            "sbx?foo=1",
            "sbx#frag",
            "%2e%2e",
            "sbx%2fevil",
            "sbx%2Fevil",
            "sbx%5cevil",
            "sbx%00evil",
        ]

        with mock.patch.object(self.client, "_request") as mock_req:
            for bad in bad_segments:
                with self.assertRaises(Ring0Error) as ctx:
                    _validate_path_segment(bad, "sandbox_id")
                self.assertEqual(ctx.exception.code, "invalid_argument")

                with self.assertRaises(Ring0Error) as ctx:
                    self.client.get_sandbox(bad)
                self.assertEqual(ctx.exception.code, "invalid_argument")

                with self.assertRaises(Ring0Error) as ctx:
                    self.client.delete_secret(bad)
                self.assertEqual(ctx.exception.code, "invalid_argument")

                with self.assertRaises(Ring0Error) as ctx:
                    self.client.resolve_approval("sbx-1", bad, approved=True)
                self.assertEqual(ctx.exception.code, "invalid_argument")

                with self.assertRaises(Ring0Error) as ctx:
                    self.client.preview_url(bad, 8080)
                self.assertEqual(ctx.exception.code, "invalid_argument")

            mock_req.assert_not_called()

    def test_procedures_all_15_endpoints_and_models(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []

        sample_cap = {
            "kind": "read",
            "domain": "api.stripe.com",
            "methods": ["GET"],
            "path_prefix": "/v1/charges/",
            "secret_ref": "secret:STRIPE_API_KEY",
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
            "target_name": "stripe",
            "description": "Read Stripe charges",
        }
        sample_fixture = {
            "name": "small_refund_ok",
            "kind": "golden",
            "input": {"charge_id": "ch_1234", "refund_cents": 4500, "currency": "usd", "reason": "duplicate"},
            "expected_status": "completed",
            "expected_decision": "refunded",
            "http_mocks": [
                {
                    "method": "GET",
                    "domain": "api.stripe.com",
                    "path_prefix": "/v1/charges/",
                    "status_code": 200,
                    "body": {
                        "id": "ch_1234",
                        "amount": 120000,
                        "amount_refunded": 20000,
                        "currency": "usd",
                        "disputed": False,
                    },
                    "phase": "plan",
                }
            ],
        }
        sample_policy = {
            "auto_approve_max": 50000,
            "policy_field": "refund_cents",
            "daily_value_cap": 500000,
            "max_pending_approvals": 25,
            "rate_limit_per_hour": 120,
            "concurrency_limit": 10,
            "concurrency_key": "charge_id",
            "max_phase_duration_secs": 30,
            "approval_timeout_secs": 21600,
            "require_approval_always": False,
            "allowed_caller_key_ids": [],
        }
        sample_pinned = {
            "id": "ptest_01",
            "name": "reject_disputed",
            "input": {"charge_id": "ch_disp", "refund_cents": 1000},
            "expected_status": "rejected",
            "expected_decision": "disputed",
            "simulate_decision": "approve",
            "simulate_drift": False,
            "created_at": 1797379220,
        }
        sample_single_sim = {
            "name": "custom_input",
            "category": "custom",
            "passed": True,
            "status": "completed",
            "plan": {"charge_id": "ch_1234", "refund_cents": 4500},
            "output": {"decision": "refunded", "refund_id": "re_123"},
            "error": None,
            "traces": [{"phase": "plan", "method": "GET", "domain": "api.stripe.com"}],
            "host_verified_facts": ["GET api.stripe.com/v1/charges/ch_1234 -> 200"],
            "untrusted_claims": [],
            "effects": [{"kind": "write", "domain": "api.stripe.com"}],
            "duration_ms": 14,
        }
        sample_sim_report = {
            "passed": True,
            "build_ok": True,
            "static_checks_ok": True,
            "static_issues": [],
            "golden_passed": 1,
            "golden_total": 1,
            "adversarial_passed": 12,
            "adversarial_total": 12,
            "approval_branches_passed": 2,
            "approval_branches_total": 2,
            "pinned_passed": 0,
            "pinned_total": 0,
            "observed_capabilities": [sample_cap],
            "untested_capabilities": [],
            "cases": [sample_single_sim],
            "behavioral_diff": [],
            "simulated_at": 1797379210,
        }
        sample_proc = {
            "id": "proc_0123456789ab",
            "org_id": "org-1",
            "slug": "issue-refund",
            "name": "Issue Stripe Refund",
            "description": "Validates a Stripe charge and issues a refund with approval above $500.",
            "status": "active",
            "active_revision": 1,
            "latest_revision": 1,
            "policy": sample_policy,
            "pinned_tests": [],
            "invocation_count": 4,
            "pending_approvals_count": 1,
            "created_at": 1797379200,
            "updated_at": 1797379200,
        }
        sample_rev = {
            "id": "prev_0123456789ab",
            "procedure_id": "proc_0123456789ab",
            "revision": 1,
            "status": "approved",
            "summary": "Initial refund procedure",
            "source_go": "package procedure\n",
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "requested_capabilities": [sample_cap],
            "authorized_capabilities": [sample_cap],
            "fixtures": [sample_fixture],
            "artifact_sha256": "sha256:aaa",
            "manifest_sha256": "sha256:bbb",
            "simulation": sample_sim_report,
            "review_note": None,
            "approved_by": "usr-1",
            "approved_at": 1797379250,
            "created_at": 1797379200,
            "updated_at": 1797379250,
        }
        sample_inv = {
            "invocation_id": "pinv_0123456789ab",
            "procedure_id": "proc_0123456789ab",
            "procedure_slug": "issue-refund",
            "org_id": "org-1",
            "revision": 1,
            "manifest_sha256": "sha256:bbb",
            "caller_key_id": "key-1",
            "idempotency_key": "ticket-98412-1",
            "input_sha256": "sha256:ccc",
            "input": {"charge_id": "ch_1234", "refund_cents": 4500},
            "status": "completed",
            "plan": {"charge_id": "ch_1234", "refund_cents": 4500},
            "plan_hash": "sha256:ddd",
            "plan_summary": "Refund $45.00 on ch_1234",
            "policy_fields": {"refund_cents": 4500},
            "approval": None,
            "effects": [{"domain": "api.stripe.com", "method": "POST"}],
            "outbox": [],
            "output": {"decision": "refunded", "refund_id": "re_123"},
            "error_code": None,
            "error_message": None,
            "receipt_id": "rcpt-123",
            "plan_duration_ms": 180,
            "execute_duration_ms": 210,
            "created_at": 1797379300,
            "updated_at": 1797379301,
            "completed_at": 1797379301,
        }

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            auth: bool = True,
            raw_bytes: bool = False,
            expect_empty: bool = False,
            timeout: float | None = None,
        ) -> Any:
            calls.append(
                {
                    "method": method,
                    "path": path,
                    "body": body,
                    "query": query,
                    "headers": headers,
                    "timeout": timeout,
                }
            )
            if method == "GET" and path == "/procedures":
                return {"procedures": [sample_proc]}
            if method == "POST" and path == "/procedures":
                return {"procedure": sample_proc, "revision": sample_rev}
            if method == "GET" and path == "/procedures/issue-refund":
                return {"procedure": sample_proc, "revisions": [sample_rev]}
            if method == "POST" and path == "/procedures/proc_0123456789ab/revisions":
                return {
                    "procedure": {**sample_proc, "latest_revision": 2},
                    "revision": {**sample_rev, "revision": 2},
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/simulate":
                return {
                    "procedure": sample_proc,
                    "revision": sample_rev,
                    "simulation": sample_sim_report,
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/submit":
                return {
                    "procedure": sample_proc,
                    "revision": {**sample_rev, "status": "pending_approval"},
                    "review_url": "https://ring0.run/console/procedures/proc_0123456789ab",
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/test-input":
                return {"simulation_run": sample_single_sim}
            if method == "POST" and path == "/procedures/proc_0123456789ab/test-cases":
                return {
                    "procedure": {**sample_proc, "pinned_tests": [sample_pinned]},
                    "test_case": sample_pinned,
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/approve":
                return {"procedure": sample_proc, "revision": sample_rev}
            if method == "PUT" and path == "/procedures/proc_0123456789ab/policy":
                return {
                    "procedure": {
                        **sample_proc,
                        "status": (body or {}).get("status", "active"),
                        "policy": {
                            **sample_policy,
                            "auto_approve_max": (body or {}).get("auto_approve_max"),
                        },
                    }
                }
            if method == "POST" and path == "/procedures/issue-refund/invoke":
                if (body or {}).get("input", {}).get("refund_cents") == 95000:
                    return {**sample_inv, "status": "awaiting_approval", "completed_at": None}
                return sample_inv
            if method == "GET" and path == "/procedures/issue-refund/invocations":
                return {"invocations": [sample_inv]}
            if method == "GET" and path == "/procedures/issue-refund/invocations/pinv_0123456789ab":
                return sample_inv
            if method == "POST" and path == "/procedures/issue-refund/invocations/pinv_0123456789ab/decide":
                return {**sample_inv, "status": "completed", "approval": {"decision": (body or {}).get("decision")}}
            if method == "POST" and path == "/procedures/issue-refund/invocations/pinv_0123456789ab/action":
                return {
                    **sample_inv,
                    "status": "cancelled" if (body or {}).get("action") == "cancel" else "completed",
                }
            raise AssertionError(f"unexpected {method} {path}")

        cap_obj = ProcedureCapability.from_dict(sample_cap)
        self.assertEqual(ProcedureCapability.from_dict(cap_obj.to_dict()), cap_obj)
        fixture_obj = ProcedureFixture.from_dict(sample_fixture)
        self.assertEqual(ProcedureFixture.from_dict(fixture_obj.to_dict()), fixture_obj)
        policy_obj = ProcedurePolicy.from_dict(sample_policy)
        self.assertEqual(ProcedurePolicy.from_dict(policy_obj.to_dict()), policy_obj)
        pinned_obj = ProcedurePinnedTest.from_dict(sample_pinned)
        self.assertEqual(ProcedurePinnedTest.from_dict(pinned_obj.to_dict()), pinned_obj)
        sim_obj = ProcedureSimulationReport.from_dict(sample_sim_report)
        self.assertEqual(ProcedureSimulationReport.from_dict(sim_obj.to_dict()), sim_obj)
        inv_obj = ProcedureInvocationRecord.from_dict(sample_inv)
        self.assertEqual(ProcedureInvocationRecord.from_dict(inv_obj.to_dict()), inv_obj)

        with patch.object(self.client, "_request", side_effect=fake_request):
            listed = self.client.list_procedures(status="active", limit=25)
            self.assertEqual(len(listed), 1)
            self.assertIsInstance(listed[0], ProcedureRecord)
            self.assertEqual(calls[-1]["query"], {"status": "active", "limit": 25})

            created = self.client.create_procedure(
                slug="issue-refund",
                name="Issue Stripe Refund",
                description="Validates a Stripe charge and issues a refund with approval above $500.",
                source_go="package procedure\n",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                requested_capabilities=[cap_obj],
                fixtures=[fixture_obj],
                policy=ProcedurePolicy(auto_approve_max=50000, policy_field="refund_cents"),
            )
            self.assertIsInstance(created, ProcedureRevisionResult)
            self.assertIsInstance(created.revision, ProcedureRevisionRecord)
            self.assertEqual(created.procedure.id, "proc_0123456789ab")

            fetched = self.client.get_procedure("issue-refund")
            self.assertIsInstance(fetched, GetProcedureResult)
            self.assertEqual(len(fetched.revisions), 1)

            revised = self.client.create_procedure_revision(
                "proc_0123456789ab",
                summary="Handle partial refunds",
                source_go="package procedure\n// rev 2\n",
                fixtures=[
                    ProcedureFixture(
                        name="small_refund_ok",
                        input={"charge_id": "ch_1234", "refund_cents": 4500},
                        http_mocks=[ProcedureHttpMock(method="GET", domain="api.stripe.com", path_prefix="/v1/charges/", status_code=200, body={})],
                    )
                ],
            )
            self.assertEqual(revised.revision.revision, 2)

            sim = self.client.simulate_procedure("proc_0123456789ab", revision=2, run_adversarial=True)
            self.assertIsInstance(sim, SimulateProcedureResult)
            self.assertTrue(sim.simulation.passed)
            self.assertEqual(sim.simulation.adversarial_passed, 12)

            submitted = self.client.submit_procedure_for_approval("proc_0123456789ab", revision=2)
            self.assertIsInstance(submitted, SubmitProcedureResult)
            self.assertIn("proc_0123456789ab", submitted.review_url)

            single = self.client.test_procedure_input(
                "proc_0123456789ab",
                {"charge_id": "ch_1234", "refund_cents": 4500},
                revision=2,
                simulate_decision="approve",
                simulate_drift=False,
                simulate_outbox_failure=False,
                fixtures_override=[fixture_obj],
            )
            self.assertIsInstance(single, ProcedureSingleSimResult)
            self.assertTrue(single.passed)
            self.assertEqual(single.duration_ms, 14)

            saved_case = self.client.save_procedure_test_case(
                "proc_0123456789ab",
                name="reject_disputed",
                input={"charge_id": "ch_disp", "refund_cents": 1000},
                expected_status="rejected",
                expected_decision="disputed",
                simulate_decision="approve",
                simulate_drift=False,
            )
            self.assertIsInstance(saved_case, SaveProcedureTestCaseResult)
            self.assertEqual(saved_case.test_case.name, "reject_disputed")

            approved = self.client.approve_procedure(
                "proc_0123456789ab",
                "approve",
                revision=2,
                note="Looks solid",
                authorized_capabilities=[cap_obj],
            )
            self.assertEqual(approved.revision.status, "approved")

            updated_pol = self.client.update_procedure_policy(
                "proc_0123456789ab",
                status="disabled",
                auto_approve_max=None,
                require_approval_always=True,
                allowed_caller_key_ids=["key-1"],
            )
            self.assertEqual(updated_pol.status, "disabled")
            self.assertIn("auto_approve_max", calls[-1]["body"])
            self.assertIsNone(calls[-1]["body"]["auto_approve_max"])

            invoked = self.client.invoke_procedure(
                "issue-refund",
                {"charge_id": "ch_1234", "refund_cents": 4500},
                revision=1,
                idempotency_key="ticket-98412-1",
            )
            self.assertIsInstance(invoked, ProcedureInvocationRecord)
            self.assertEqual(invoked.invocation_id, "pinv_0123456789ab")
            self.assertEqual(calls[-1]["headers"], {"Idempotency-Key": "ticket-98412-1"})
            self.assertEqual(calls[-1]["body"]["idempotency_key"], "ticket-98412-1")

            awaiting = self.client.invoke_procedure(
                "issue-refund",
                input={"charge_id": "ch_1234", "refund_cents": 95000},
                idempotency_key="ticket-98412-2",
            )
            self.assertEqual(awaiting.status, "awaiting_approval")

            inv_list = self.client.list_procedure_invocations("issue-refund", status="completed", limit=10)
            self.assertEqual(len(inv_list), 1)
            self.assertEqual(calls[-1]["query"], {"status": "completed", "limit": 10})

            inv_got = self.client.get_procedure_invocation("issue-refund", "pinv_0123456789ab")
            self.assertEqual(inv_got.receipt_id, "rcpt-123")

            decided = self.client.decide_procedure_approval(
                "issue-refund",
                "pinv_0123456789ab",
                "approve",
                note="Verified ticket",
            )
            self.assertEqual(decided.status, "completed")

            cancelled = self.client.act_on_procedure_invocation(
                "issue-refund",
                "pinv_0123456789ab",
                "cancel",
                note="Duplicate request",
            )
            self.assertEqual(cancelled.status, "cancelled")

            with self.assertRaises(Ring0Error) as ctx:
                self.client.get_procedure("../secrets")
            self.assertEqual(ctx.exception.code, "invalid_argument")

            with self.assertRaises(Ring0Error) as ctx:
                self.client.get_procedure_invocation("issue-refund", "../other")
            self.assertEqual(ctx.exception.code, "invalid_argument")

        visited = {(c["method"], c["path"]) for c in calls}
        for expected in [
            ("GET", "/procedures"),
            ("POST", "/procedures"),
            ("GET", "/procedures/issue-refund"),
            ("POST", "/procedures/proc_0123456789ab/revisions"),
            ("POST", "/procedures/proc_0123456789ab/simulate"),
            ("POST", "/procedures/proc_0123456789ab/submit"),
            ("POST", "/procedures/proc_0123456789ab/test-input"),
            ("POST", "/procedures/proc_0123456789ab/test-cases"),
            ("POST", "/procedures/proc_0123456789ab/approve"),
            ("PUT", "/procedures/proc_0123456789ab/policy"),
            ("POST", "/procedures/issue-refund/invoke"),
            ("GET", "/procedures/issue-refund/invocations"),
            ("GET", "/procedures/issue-refund/invocations/pinv_0123456789ab"),
            ("POST", "/procedures/issue-refund/invocations/pinv_0123456789ab/decide"),
            ("POST", "/procedures/issue-refund/invocations/pinv_0123456789ab/action"),
        ]:
            self.assertIn(expected, visited)

    def test_event_bound_authority_all_11_endpoints_and_models(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []

        sample_source = {
            "id": "asrc_0123456789ab",
            "org_id": "org-1",
            "slug": "stripe-refund-events",
            "name": "Stripe Refund Events",
            "description": "Verifies refund webhooks and mints single-use authority grants.",
            "status": "active",
            "version": 1,
            "ingest_mode": "standard_webhooks",
            "ingest_url": "https://api.ring0.run/api/v1/authority/ingest/tok_abc123",
            "authority_namespace": "stripe-refund-events",
            "allowed_procedures": [
                {"procedure_id": "proc_0123456789ab", "manifest_sha256": "sha256:" + "a" * 64}
            ],
            "event_type_field": "/type",
            "allowed_event_types": ["charge.dispute.closed"],
            "event_id_pointer": "@header:webhook-id",
            "business_operation_id_pointer": "/data/charge_id",
            "facts_schema": [
                {
                    "name": "charge_id",
                    "pointer": "/data/charge_id",
                    "value_type": "string",
                    "required": True,
                    "string_format": "id_token",
                    "agent_visible": True,
                    "guest_visible": True,
                },
                {
                    "name": "max_refund_cents",
                    "pointer": "/data/amount",
                    "value_type": "integer",
                    "required": True,
                    "min_int": 1,
                    "max_int": 100000,
                    "agent_visible": True,
                    "guest_visible": True,
                },
            ],
            "default_ttl_secs": 3600,
            "max_mints_per_hour": 500,
            "max_active_grants": 1000,
            "has_signing_secret": True,
            "previous_secret_expires_at": None,
            "signing_secret": "whsec_generated_once_secret_123456",
            "created_at": 1797379200,
            "updated_at": 1797379200,
        }

        sample_delivery = {
            "id": "adlv_0123456789ab",
            "org_id": "org-1",
            "source_id": "asrc_0123456789ab",
            "status": "minted",
            "reason": "ok",
            "event_type": "charge.dispute.closed",
            "grant_id": "agrt_0123456789ab",
            "created_at": 1797379250,
        }

        sample_grant = {
            "id": "agrt_0123456789ab",
            "org_id": "org-1",
            "source_id": "asrc_0123456789ab",
            "source_slug": "stripe-refund-events",
            "source_version": 1,
            "authority_namespace": "stripe-refund-events",
            "external_event_id": "msg_evt_001",
            "business_operation_id": "ch_1234",
            "event_type": "charge.dispute.closed",
            "event_payload_sha256": "sha256:" + "b" * 64,
            "facts": {"charge_id": "ch_1234", "max_refund_cents": 5000},
            "facts_commitment_sha256": "sha256:" + "c" * 64,
            "allowed_procedures": [
                {"procedure_id": "proc_0123456789ab", "manifest_sha256": "sha256:" + "a" * 64}
            ],
            "status": "active",
            "attempt_epoch": 0,
            "expires_at": 1797382800,
            "created_at": 1797379250,
            "updated_at": 1797379250,
        }

        sample_transition = {
            "id": "atrn_0123456789ab",
            "grant_id": "agrt_0123456789ab",
            "org_id": "org-1",
            "from_status": "none",
            "to_status": "active",
            "attempt_epoch": 0,
            "invocation_id": None,
            "actor": "key-mint-1",
            "reason": "minted",
            "created_at": 1797379250,
        }

        sample_authority_cfg = ProcedureAuthorityConfig(
            require_grant=True,
            allowed_source_ids=["asrc_0123456789ab"],
            waive_human_approval=True,
            operation=AuthorityOperationSpec(
                connection="stripe",
                method="POST",
                origin="https://api.stripe.com",
                path_template="/v1/refunds",
                encoding="form",
                fields={
                    "charge": AuthorityFieldBinding(source="fact", fact="charge_id"),
                    "amount": AuthorityFieldBinding(
                        source="plan",
                        plan_pointer="/refund_cents",
                        value_type="positive_integer",
                        lte_fact="max_refund_cents",
                    ),
                    "reason": AuthorityFieldBinding(
                        source="literal", literal="requested_by_customer"
                    ),
                },
                static_headers={"Stripe-Version": "2024-06-20"},
            ),
        )

        sample_inv_authority = {
            "grant_id": "agrt_0123456789ab",
            "source_id": "asrc_0123456789ab",
            "source_slug": "stripe-refund-events",
            "source_version": 1,
            "attempt_epoch": 1,
            "facts_commitment_sha256": "sha256:" + "c" * 64,
            "operation_sha256": "sha256:" + "d" * 64,
            "operation_preview": {
                "connection": "stripe",
                "method": "POST",
                "origin": "https://api.stripe.com",
                "exact_path": "/v1/refunds",
                "content_type": "application/x-www-form-urlencoded",
                "body_preview": "amount=4500&charge=ch_1234&reason=requested_by_customer",
                "operation_sha256": "sha256:" + "d" * 64,
                "static_headers": {"Stripe-Version": "2024-06-20"},
            },
            "dispatch_status": "consumed",
            "upstream_status": 200,
            "request_sha256": "sha256:" + "e" * 64,
        }

        # Verify model serialization round-trips
        src_obj = AuthoritySourceView.from_dict(sample_source)
        self.assertEqual(AuthoritySourceView.from_dict(src_obj.to_dict()), src_obj)
        dlv_obj = AuthorityDeliveryRecord.from_dict(sample_delivery)
        self.assertEqual(AuthorityDeliveryRecord.from_dict(dlv_obj.to_dict()), dlv_obj)
        grant_obj = AuthorityGrantView.from_dict(sample_grant)
        self.assertEqual(AuthorityGrantView.from_dict(grant_obj.to_dict()), grant_obj)
        trn_obj = AuthorityTransitionRecord.from_dict(sample_transition)
        self.assertEqual(AuthorityTransitionRecord.from_dict(trn_obj.to_dict()), trn_obj)
        self.assertEqual(
            ProcedureAuthorityConfig.from_dict(sample_authority_cfg.to_dict()),
            sample_authority_cfg,
        )
        inv_auth_obj = ProcedureInvocationAuthority.from_dict(sample_inv_authority)
        self.assertEqual(
            ProcedureInvocationAuthority.from_dict(inv_auth_obj.to_dict()), inv_auth_obj
        )
        self.assertIsInstance(inv_auth_obj.operation_preview, CompiledAuthorityOperationPreview)

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            auth: bool = True,
            raw_bytes: bool = False,
            expect_empty: bool = False,
            timeout: float | None = None,
        ) -> Any:
            calls.append(
                {
                    "method": method,
                    "path": path,
                    "body": body,
                    "query": query,
                    "headers": headers,
                }
            )
            if method == "GET" and path == "/authority/sources":
                return {"sources": [sample_source]}
            if method == "POST" and path == "/authority/sources":
                return sample_source
            if method == "GET" and path == "/authority/sources/asrc_0123456789ab":
                return {"source": sample_source, "recent_deliveries": [sample_delivery]}
            if method == "PUT" and path == "/authority/sources/asrc_0123456789ab":
                return {
                    **sample_source,
                    "version": 2,
                    "status": (body or {}).get("status", "active"),
                }
            if method == "POST" and path == "/authority/sources/asrc_0123456789ab/rotate-secret":
                return {
                    **sample_source,
                    "version": 3,
                    "previous_secret_expires_at": 1797382800,
                    "signing_secret": "whsec_rotated_secret_987654",
                }
            if method == "POST" and path == "/authority/sources/asrc_0123456789ab/test-extract":
                return {
                    "valid": True,
                    "event_type": "charge.dispute.closed",
                    "external_event_id": "msg_evt_001",
                    "business_operation_id": "ch_1234",
                    "facts": {"charge_id": "ch_1234", "max_refund_cents": 5000},
                    "agent_visible_facts": {"charge_id": "ch_1234", "max_refund_cents": 5000},
                    "guest_visible_facts": {"charge_id": "ch_1234", "max_refund_cents": 5000},
                }
            if method == "POST" and path == "/authority/sources/asrc_0123456789ab/events":
                return {"accepted": True, "deduplicated": False, "grant": sample_grant}
            if method == "GET" and path == "/authority/grants":
                return {"grants": [sample_grant]}
            if method == "GET" and path == "/authority/grants/agrt_0123456789ab":
                return {"grant": sample_grant, "transitions": [sample_transition]}
            if method == "POST" and path == "/authority/grants/agrt_0123456789ab/revoke":
                return {
                    "grant": {**sample_grant, "status": "revoked", "revoked_by": "usr-1"},
                    "cancelled_invocation_id": "pinv_cancelled_1",
                }
            if method == "POST" and path == "/authority/grants/agrt_0123456789ab/reconcile":
                return {
                    "grant": {
                        **sample_grant,
                        "status": "consumed"
                        if (body or {}).get("action") == "mark_consumed"
                        else "closed",
                        "reconcile_note": (body or {}).get("note"),
                    }
                }
            if method == "POST" and path == "/procedures":
                return {
                    "procedure": {
                        "id": "proc_0123456789ab",
                        "org_id": "org-1",
                        "slug": "refund-eba",
                        "name": "Refund",
                    },
                    "revision": {
                        "id": "prev_1",
                        "procedure_id": "proc_0123456789ab",
                        "revision": 1,
                        "fixtures": (body or {}).get("fixtures", []),
                        "authority": (body or {}).get("authority"),
                    },
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/revisions":
                return {
                    "procedure": {
                        "id": "proc_0123456789ab",
                        "org_id": "org-1",
                        "slug": "refund-eba",
                        "name": "Refund",
                        "latest_revision": 2,
                    },
                    "revision": {
                        "id": "prev_2",
                        "procedure_id": "proc_0123456789ab",
                        "revision": 2,
                        "authority": (body or {}).get("authority"),
                    },
                }
            if method == "POST" and path == "/procedures/proc_0123456789ab/test-input":
                return {
                    "simulation_run": {
                        "name": "custom",
                        "category": "custom",
                        "passed": True,
                        "status": "completed",
                        "duration_ms": 9,
                    }
                }
            if method == "POST" and path == "/procedures/refund-eba/invoke":
                return {
                    "invocation_id": "pinv_eba_1",
                    "procedure_id": "proc_0123456789ab",
                    "procedure_slug": "refund-eba",
                    "org_id": "org-1",
                    "revision": 2,
                    "input": (body or {}).get("input", {}),
                    "status": "completed",
                    "authority": sample_inv_authority,
                    "receipt_id": "rcpt_eba_1",
                }
            if method == "GET" and path == "/receipts/rcpt_eba_1":
                return {
                    "id": "rcpt_eba_1",
                    "org_id": "org-1",
                    "sandbox_id": "sbx_eba_1",
                    "trigger": "procedure_execute",
                    "key_id": "k1",
                    "payload_sha256": "sha256:abc",
                    "issued_at": "2026-12-16T00:00:00Z",
                    "envelope": {"payloadType": "application/vnd.ring0.receipt+json", "payload": "e30=", "signatures": []},
                    "receipt": {
                        "procedure": {
                            "procedure_id": "proc_0123456789ab",
                            "procedure_slug": "refund-eba",
                            "revision": 2,
                            "invocation_id": "pinv_eba_1",
                            "phase": "execute",
                            "manifest_sha256": "sha256:" + "a" * 64,
                            "authority_grant_id": "agrt_0123456789ab",
                            "authority_source_id": "asrc_0123456789ab",
                            "authority_source_version": 1,
                            "authority_facts_commitment": "sha256:" + "c" * 64,
                            "authority_operation_sha256": "sha256:" + "d" * 64,
                            "authority_attempt_epoch": 1,
                            "authority_dispatch_status": "consumed",
                            "authority_upstream_status": 200,
                            "authority_request_sha256": "sha256:" + "e" * 64,
                        }
                    },
                }
            raise AssertionError(f"unexpected {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            sources = self.client.list_authority_sources()
            self.assertEqual(len(sources), 1)
            self.assertIsInstance(sources[0], AuthoritySourceView)

            created_src = self.client.create_authority_source(
                slug="stripe-refund-events",
                name="Stripe Refund Events",
                ingest_mode="standard_webhooks",
                allowed_procedures=[AuthorityPinnedProcedure(procedure_id="proc_0123456789ab")],
                event_type_field="/type",
                allowed_event_types=["charge.dispute.closed"],
                event_id_pointer="@header:webhook-id",
                business_operation_id_pointer="/data/charge_id",
                facts_schema=[
                    AuthorityFactExtractor(
                        name="charge_id",
                        pointer="/data/charge_id",
                        value_type="string",
                        string_format="id_token",
                        agent_visible=True,
                    )
                ],
            )
            self.assertEqual(created_src.signing_secret, "whsec_generated_once_secret_123456")

            fetched_src = self.client.get_authority_source("asrc_0123456789ab")
            self.assertIsInstance(fetched_src, GetAuthoritySourceResult)
            self.assertEqual(len(fetched_src.recent_deliveries), 1)

            updated_src = self.client.update_authority_source(
                "asrc_0123456789ab",
                status="disabled",
                event_type_field=None,
                default_ttl_secs=7200,
            )
            self.assertEqual(updated_src.version, 2)
            self.assertEqual(updated_src.status, "disabled")
            self.assertIn("event_type_field", calls[-1]["body"])
            self.assertIsNone(calls[-1]["body"]["event_type_field"])

            rotated = self.client.rotate_authority_source_secret(
                "asrc_0123456789ab", grace_period_secs=1800
            )
            self.assertEqual(rotated.signing_secret, "whsec_rotated_secret_987654")
            self.assertEqual(calls[-1]["body"]["grace_period_secs"], 1800)

            dry_run = self.client.test_authority_source_extract(
                "asrc_0123456789ab",
                {"type": "charge.dispute.closed", "data": {"charge_id": "ch_1234", "amount": 5000}},
                webhook_id="msg_evt_001",
            )
            self.assertIsInstance(dry_run, TestAuthorityExtractResult)
            self.assertTrue(dry_run.valid)
            self.assertEqual(dry_run.business_operation_id, "ch_1234")

            minted = self.client.mint_authority_event(
                "asrc_0123456789ab",
                {"id": "evt_1", "type": "charge.dispute.closed", "data": {"charge_id": "ch_1234", "amount": 5000}},
            )
            self.assertIsInstance(minted, MintAuthorityEventResult)
            self.assertTrue(minted.accepted)
            self.assertFalse(minted.deduplicated)
            self.assertEqual(minted.grant.id if minted.grant else None, "agrt_0123456789ab")

            grants = self.client.list_authority_grants(
                source_id="asrc_0123456789ab",
                procedure_id="proc_0123456789ab",
                status="active",
                limit=25,
            )
            self.assertEqual(len(grants), 1)
            self.assertEqual(
                calls[-1]["query"],
                {
                    "source_id": "asrc_0123456789ab",
                    "procedure_id": "proc_0123456789ab",
                    "status": "active",
                    "limit": 25,
                },
            )

            fetched_grant = self.client.get_authority_grant("agrt_0123456789ab")
            self.assertIsInstance(fetched_grant, GetAuthorityGrantResult)
            self.assertEqual(len(fetched_grant.transitions or []), 1)

            revoked = self.client.revoke_authority_grant(
                "agrt_0123456789ab", reason="customer_withdrew_request"
            )
            self.assertIsInstance(revoked, RevokeAuthorityGrantResult)
            self.assertEqual(revoked.grant.status, "revoked")
            self.assertEqual(revoked.cancelled_invocation_id, "pinv_cancelled_1")

            reconciled = self.client.reconcile_authority_grant(
                "agrt_0123456789ab",
                "mark_consumed",
                note="Verified refund re_999 in Stripe dashboard",
            )
            self.assertIsInstance(reconciled, ReconcileAuthorityGrantResult)
            self.assertEqual(reconciled.grant.status, "consumed")
            self.assertEqual(
                reconciled.grant.reconcile_note,
                "Verified refund re_999 in Stripe dashboard",
            )

            created_proc = self.client.create_procedure(
                slug="refund-eba",
                name="Refund",
                description="Authority-bound refund",
                source_go="package procedure\n",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                fixtures=[
                    ProcedureFixture(
                        name="with_grant",
                        input={"refund_cents": 4500},
                        authority_grant=AuthorityFixtureGrant(
                            source_id="asrc_0123456789ab",
                            event_type="charge.dispute.closed",
                            facts={"charge_id": "ch_1234", "max_refund_cents": 5000},
                        ),
                    )
                ],
                authority=sample_authority_cfg,
            )
            self.assertIsNotNone(created_proc.revision.authority)
            self.assertTrue(created_proc.revision.authority.require_grant)
            self.assertEqual(
                created_proc.revision.fixtures[0].authority_grant.source_id,
                "asrc_0123456789ab",
            )

            revised_proc = self.client.create_procedure_revision(
                "proc_0123456789ab",
                summary="Tighten authority operation",
                source_go="package procedure\n// v2\n",
                authority=sample_authority_cfg,
            )
            self.assertEqual(revised_proc.revision.authority.operation.method, "POST")

            sim_run = self.client.test_procedure_input(
                "proc_0123456789ab",
                {"refund_cents": 4500},
                authority_grant=AuthorityFixtureGrant(
                    source_slug="stripe-refund-events",
                    facts={"charge_id": "ch_1234", "max_refund_cents": 5000},
                ),
            )
            self.assertTrue(sim_run.passed)
            self.assertEqual(
                calls[-1]["body"]["authority_grant"]["source_slug"],
                "stripe-refund-events",
            )

            inv = self.client.invoke_procedure(
                "refund-eba",
                {"refund_cents": 4500},
                idempotency_key="eba-inv-1",
                grant_id="agrt_0123456789ab",
            )
            self.assertEqual(calls[-1]["body"]["grant_id"], "agrt_0123456789ab")
            self.assertIsNotNone(inv.authority)
            self.assertEqual(inv.authority.grant_id, "agrt_0123456789ab")
            self.assertEqual(inv.authority.operation_preview.exact_path, "/v1/refunds")
            self.assertEqual(inv.authority.dispatch_status, "consumed")

            rcpt = self.client.get_receipt("rcpt_eba_1")
            self.assertIsInstance(rcpt.procedure, ReceiptProcedureMetadata)
            self.assertEqual(rcpt.procedure.authority_grant_id, "agrt_0123456789ab")
            self.assertEqual(rcpt.procedure.authority_upstream_status, 200)
            self.assertEqual(
                ReceiptProcedureMetadata.from_dict(rcpt.procedure.to_dict()),
                rcpt.procedure,
            )

            with self.assertRaises(Ring0Error) as ctx:
                self.client.get_authority_source("../secrets")
            self.assertEqual(ctx.exception.code, "invalid_argument")

            with self.assertRaises(Ring0Error) as ctx:
                self.client.get_authority_grant("../other")
            self.assertEqual(ctx.exception.code, "invalid_argument")

        visited = {(c["method"], c["path"]) for c in calls}
        for expected in [
            ("GET", "/authority/sources"),
            ("POST", "/authority/sources"),
            ("GET", "/authority/sources/asrc_0123456789ab"),
            ("PUT", "/authority/sources/asrc_0123456789ab"),
            ("POST", "/authority/sources/asrc_0123456789ab/rotate-secret"),
            ("POST", "/authority/sources/asrc_0123456789ab/test-extract"),
            ("POST", "/authority/sources/asrc_0123456789ab/events"),
            ("GET", "/authority/grants"),
            ("GET", "/authority/grants/agrt_0123456789ab"),
            ("POST", "/authority/grants/agrt_0123456789ab/revoke"),
            ("POST", "/authority/grants/agrt_0123456789ab/reconcile"),
        ]:
            self.assertIn(expected, visited)

    def test_sandbox_deletion_protection_is_read_only(self) -> None:
        from ring0_sdk.models import Sandbox

        base = {
            "id": "sbx-dp",
            "size": "micro",
            "region": "us-east",
            "state": "running",
            "nested_kvm": False,
            "generation": 1,
            "node_id": "n-1",
            "ssh_command": "ring0 ssh sbx-dp",
            "preview_base_url": "https://on.ring0.run/s/sbx-dp",
            "idle_hibernate_secs": 0,
            "hard_ttl_secs": 86400,
            "last_state_change_unix": 0,
            "created_at": "2026-12-19T00:00:00Z",
        }
        self.assertFalse(Sandbox.from_dict(base).deletion_protection)
        self.assertTrue(Sandbox.from_dict({**base, "deletion_protection": True}).deletion_protection)
        self.assertFalse(hasattr(self.client, "set_deletion_protection"))
        self.assertFalse(hasattr(self.client, "set_sandbox_deletion_protection"))


    def test_create_sandbox_serializes_server_side_secrets(self) -> None:
        from ring0_sdk import SandboxSecretAttachSpec

        captured: list[dict[str, object]] = []

        def fake_request(method: str, path: str, **kwargs: object) -> dict[str, object]:
            captured.append({"method": method, "path": path, "body": kwargs.get("body")})
            return {
                "id": "sbx-sec-py",
                "size": "small",
                "region": "us-east",
                "state": "running",
                "nested_kvm": False,
                "generation": 1,
                "node_id": "n-1",
                "ssh_command": "ring0 ssh sbx-sec-py",
                "preview_base_url": "https://on.ring0.run/s/sbx-sec-py",
                "idle_hibernate_secs": 1800,
                "hard_ttl_secs": 86400,
                "last_state_change_unix": 0,
                "created_at": "2026-12-24T00:00:00Z",
            }

        with mock.patch.object(self.client, "_request", side_effect=fake_request):
            sbx = self.client.create_sandbox(
                name="secret-py",
                size="small",
                secrets=[
                    "ANTHROPIC_API_KEY",
                    SandboxSecretAttachSpec(
                        name="prod_openai",
                        env="OPENAI_API_KEY",
                        header="Authorization",
                        domains=["api.openai.com"],
                    ),
                ],
            )
        self.assertEqual(sbx.id, "sbx-sec-py")
        self.assertEqual(len(captured), 1)
        body = captured[0]["body"]
        assert isinstance(body, dict)
        self.assertEqual(
            body["secrets"],
            [
                "ANTHROPIC_API_KEY",
                {
                    "name": "prod_openai",
                    "env": "OPENAI_API_KEY",
                    "header": "Authorization",
                    "domains": ["api.openai.com"],
                },
            ],
        )

    def test_should_retry_false_short_circuits_and_lifecycle_dx_endpoints(self) -> None:
        import email.message
        import io
        import urllib.error
        from unittest.mock import patch

        attempts = 0

        def fake_open_fail(req: Any, timeout: Any = None) -> Any:
            nonlocal attempts
            attempts += 1
            hdrs = email.message.Message()
            hdrs["Content-Type"] = "application/json"
            hdrs["Should-Retry"] = "false"
            hdrs["Retry-After"] = "0"
            raise urllib.error.HTTPError(
                req.full_url,
                503,
                "Service Unavailable",
                hdrs,
                io.BytesIO(b'{"error":"maintenance","message":"do not retry"}'),
            )

        fast_client = Ring0Client(
            api_key="r0_test",
            api_url="https://api.ring0.test",
            retry_attempts=3,
            retry_base_secs=0.001,
        )
        with patch("ring0_sdk.client._NO_REDIRECT_OPENER.open", side_effect=fake_open_fail):
            with self.assertRaises(Ring0Error) as ctx:
                fast_client.get_sandbox("sbx-1")
        self.assertEqual(attempts, 1)
        self.assertIs(ctx.exception.should_retry, False)

        calls: list[tuple[str, str, Any]] = []

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            **kwargs: Any,
        ) -> Any:
            calls.append((method, path, body))
            if path.endswith("/keep-awake"):
                return {
                    "sandbox_id": "sbx-1",
                    "active": method != "DELETE",
                    "keep_awake_until_unix": None if method == "DELETE" else 1700003600,
                    "remaining_secs": 0 if method == "DELETE" else 3600,
                }
            if path.endswith("/timeline"):
                return {
                    "sandbox_id": "sbx-1",
                    "termination_reason": "compute_spend_cap_exceeded",
                    "events": [
                        {
                            "id": "tle-1",
                            "sandbox_id": "sbx-1",
                            "event_type": "spend_cap_triggered",
                            "state": "hibernated",
                            "reason": "compute_spend_cap_exceeded",
                            "cost_nanodollars": 500000000,
                            "cost_usd": 0.5,
                            "billed_running_secs": 100,
                            "ts_unix": 1700000500,
                            "created_at": "2026-12-24T00:08:20Z",
                        }
                    ],
                    "total": 1,
                    "limit": 50,
                    "has_more": False,
                }
            if path == "/docs/ask":
                return {
                    "query": "keep-awake",
                    "answer": "Use POST /api/v1/sandboxes/{id}/keep-awake",
                    "results": [
                        {
                            "title": "Keep Awake",
                            "section": "CLI",
                            "score": 7.5,
                            "snippet": "ring0 keep-awake",
                            "canonical_url": "https://ring0.run/docs/cli",
                            "markdown_url": "https://ring0.run/docs/cli.md",
                            "source": "llms-full.txt",
                        }
                    ],
                    "index_sections": 40,
                    "llms_full_url": "https://ring0.run/llms-full.txt",
                }
            if path.endswith("/wake"):
                return {
                    "sandbox": _sample_sandbox(id="sbx-1"),
                    "wake_ms": 380,
                    "generation": 2,
                    "rebooted": True,
                }
            return _sample_sandbox(
                id="sbx-1",
                max_compute_cost_usd=2.0,
                compute_cost_action="hibernate",
            )

        with patch.object(self.client, "_request", side_effect=fake_request):
            sbx = self.client.create_sandbox(
                name="cap-py",
                max_compute_cost_usd=2.0,
                compute_cost_action="hibernate",
            )
            self.assertEqual(sbx.max_compute_cost_usd, 2.0)
            self.assertEqual(sbx.compute_cost_action, "hibernate")
            lease = self.client.set_keep_awake("sbx-1", duration_secs=3600)
            self.assertTrue(lease.active)
            self.assertTrue(self.client.get_keep_awake("sbx-1").active)
            self.assertFalse(self.client.release_keep_awake("sbx-1").active)
            woke = self.client.wake_sandbox("sbx-1", reboot=True)
            self.assertTrue(woke.rebooted)
            tl = self.client.get_sandbox_timeline("sbx-1", since=1700000000, limit=50)
            self.assertEqual(tl.termination_reason, "compute_spend_cap_exceeded")
            self.assertEqual(len(tl.events), 1)
            docs = self.client.ask_docs("keep-awake", limit=3)
            self.assertEqual(docs.results[0].markdown_url, "https://ring0.run/docs/cli.md")

    def test_wake_sandbox_reboot_does_not_retry_on_503_504(self) -> None:
        import io
        import urllib.error
        from unittest.mock import patch

        retry_client = Ring0Client(
            api_url=self.client.api_url,
            api_key=VALID_KEY,
            retry_attempts=3,
            retry_base_secs=0.001,
        )

        # Normal wake retries transient 503 and succeeds on attempt 2.
        normal_calls = 0

        def fake_open_normal(req: Any, timeout: float = 60.0) -> Any:
            nonlocal normal_calls
            normal_calls += 1
            if normal_calls == 1:
                raise urllib.error.HTTPError(
                    req.full_url,
                    503,
                    "Service Unavailable",
                    hdrs={},
                    fp=io.BytesIO(b'{"error":"unavailable","message":"transient"}'),
                )

            class _Resp:
                status = 200
                headers: dict[str, str] = {}

                def read(self) -> bytes:
                    return json.dumps(
                        {
                            "sandbox": {
                                "id": "sbx-1",
                                "size": "small",
                                "region": "us-east",
                                "state": "running",
                                "nested_kvm": False,
                                "generation": 2,
                                "node_id": "n-1",
                                "ssh_command": "ring0 ssh sbx-1",
                                "preview_base_url": "https://sbx-1-8080.on.ring0.run",
                                "idle_hibernate_secs": 1800,
                                "hard_ttl_secs": 0,
                                "ttl_action": "hibernate",
                                "last_state_change_unix": 0,
                                "created_at": "2026-12-24T00:00:00Z",
                            },
                            "wake_ms": 120,
                            "generation": 2,
                        }
                    ).encode("utf-8")

                def __enter__(self) -> "_Resp":
                    return self

                def __exit__(self, *args: Any) -> bool:
                    return False

            return _Resp()

        with patch("ring0_sdk.client._NO_REDIRECT_OPENER.open", side_effect=fake_open_normal):
            res = retry_client.wake_sandbox("sbx-1")
        self.assertEqual(normal_calls, 2)
        self.assertEqual(res.wake_ms, 120)

        # Reboot wake must NOT retry on 503 or 504 to prevent double cold-boots.
        for status_code in (503, 504):
            reboot_calls = 0

            def fake_open_reboot(req: Any, timeout: float = 60.0, code: int = status_code) -> Any:
                nonlocal reboot_calls
                reboot_calls += 1
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    "Upstream Error",
                    hdrs={},
                    fp=io.BytesIO(b'{"error":"upstream_error","message":"gateway timeout"}'),
                )

            with patch("ring0_sdk.client._NO_REDIRECT_OPENER.open", side_effect=fake_open_reboot):
                with self.assertRaises(Ring0Error) as ctx:
                    retry_client.wake_sandbox("sbx-1", reboot=True)
            self.assertEqual(ctx.exception.status, status_code)
            self.assertEqual(
                reboot_calls,
                1,
                f"wake_sandbox(reboot=True) must not auto-retry on HTTP {status_code}",
            )


    def test_ephemeral_create_fork_and_stop(self) -> None:
        from ring0_sdk.models import Sandbox, StopResult

        seen: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, path: str, *, body=None, headers=None, query=None, **kwargs):
            seen.append((method, path, body))
            if method == "POST" and path == "/sandboxes":
                return {
                    "id": "sbx-eph-py",
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-eph-py",
                    "preview_base_url": "https://on.ring0.run/s/sbx-eph-py",
                    "idle_hibernate_secs": 600,
                    "hard_ttl_secs": 86400,
                    "ttl_action": "destroy",
                    "ephemeral": True,
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            if method == "POST" and path == "/sandboxes/sbx-eph-py/fork":
                return {
                    "id": "sbx-eph-py-child",
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 2,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-eph-py-child",
                    "preview_base_url": "https://on.ring0.run/s/sbx-eph-py-child",
                    "idle_hibernate_secs": 600,
                    "hard_ttl_secs": 86400,
                    "ttl_action": "destroy" if (body or {}).get("ephemeral") else "stop",
                    "ephemeral": bool((body or {}).get("ephemeral", False)),
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            raise AssertionError(f"unexpected call {method} {path}")

        orig = self.client._request
        self.client._request = fake_request  # type: ignore[method-assign]
        try:
            sbx = self.client.create_sandbox(name="scratch", size="small", ephemeral=True)
            self.assertTrue(sbx.ephemeral)
            self.assertEqual(seen[0][2]["ephemeral"], True)

            eph_child = self.client.fork_sandbox("sbx-eph-py", ephemeral=True)
            self.assertTrue(eph_child.ephemeral)
            self.assertEqual(seen[1][2]["ephemeral"], True)

            promoted = self.client.fork_sandbox("sbx-eph-py", ephemeral=False)
            self.assertFalse(promoted.ephemeral)
            self.assertEqual(seen[2][2]["ephemeral"], False)
        finally:
            self.client._request = orig  # type: ignore[method-assign]

        stopped = StopResult.from_dict(
            {
                "sandbox": {
                    "id": "sbx-eph-py",
                    "size": "small",
                    "region": "us-east",
                    "state": "stopped",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-eph-py",
                    "preview_base_url": "https://on.ring0.run/s/sbx-eph-py",
                    "idle_hibernate_secs": 600,
                    "hard_ttl_secs": 86400,
                    "ttl_action": "destroy",
                    "ephemeral": True,
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                },
                "snapshot_id": "",
                "destroyed": True,
            }
        )
        self.assertTrue(stopped.destroyed)
        self.assertTrue(stopped.sandbox.ephemeral)
        self.assertFalse(
            Sandbox.from_dict(
                {
                    "id": "sbx-persist-py",
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-persist-py",
                    "preview_base_url": "https://on.ring0.run/s/sbx-persist-py",
                    "idle_hibernate_secs": 600,
                    "hard_ttl_secs": 86400,
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            ).ephemeral
        )

    def test_gha_debug_and_right_sizing_advice(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any, Any]] = []

        def fake_request(method: str, path: str, *, query: Any = None, body: Any = None, **_: Any) -> Any:
            calls.append((method, path, query, body))
            if method == "POST" and path == "/integrations/github-actions/jobs/ghaj-1/debug":
                return {
                    "sandbox": _sample_sandbox(id="sbx-dbg-ci", name="ci-debug-1", size="small"),
                    "sandboxes": [_sample_sandbox(id="sbx-dbg-ci", name="ci-debug-1", size="small")],
                    "job_id": "ghaj-1",
                    "github_job_id": 901,
                    "github_run_id": 42,
                    "repo_full_name": "acme/app",
                    "head_sha": "abcdef1234567",
                    "head_branch": "main",
                    "size": "small",
                    "ttl_secs": 7200,
                    "race_count": 1,
                    "secret_free": True,
                    "debug_metadata_path": "/root/.ring0-ci-debug.json",
                    "repro_script_path": "/root/ring0-ci-repro.sh",
                    "ssh_command": "ring0 ssh sbx-dbg-ci",
                    "verification": {
                        "repo_full_name": "acme/app",
                        "github_job_id": 901,
                        "github_run_id": 42,
                        "poll_job_api_path": "/api/v1/integrations/github-actions/jobs/ghaj-1",
                    },
                }
            if method == "GET" and path in (
                "/sandboxes/sbx-1/right-sizing",
                "/integrations/github-actions/jobs/ghaj-1/right-sizing",
            ):
                is_job = "/jobs/" in path
                return {
                    "target_kind": "gha_job" if is_job else "sandbox",
                    "target_id": "ghaj-1" if is_job else "sbx-1",
                    "range": None if is_job else "24h",
                    "recommendation": "downsize",
                    "confidence": "high",
                    "current_size": "default",
                    "recommended_size": "small",
                    "current_spec": {
                        "size": "default",
                        "vcpus": 4,
                        "memory_mib": 8192,
                        "disk_gib": 80,
                        "hourly_usd": 0.072,
                        "monthly_usd": 52.56,
                    },
                    "recommended_spec": {
                        "size": "small",
                        "vcpus": 2,
                        "memory_mib": 4096,
                        "disk_gib": 50,
                        "hourly_usd": 0.036,
                        "monthly_usd": 26.28,
                    },
                    "plan_allows_recommended": True,
                    "min_samples_required": 2 if is_job else 3,
                    "telemetry": {
                        "sample_count": 12,
                        "sample_duration_secs": 240,
                        "avg_cpu_pct": 12.5,
                        "p95_cpu_pct": 18.0,
                        "peak_cpu_pct": 22.0,
                        "avg_ram_mib": 1200.0,
                        "p95_ram_mib": 1400.0,
                        "peak_ram_mib": 1500.0,
                        "ram_total_mib": 8192.0,
                        "p95_ram_pct": 17.09,
                        "peak_ram_pct": 18.31,
                        "oom_kills": 0,
                    },
                    "estimated_hourly_savings_usd": 0.036,
                    "estimated_monthly_savings_usd": 26.28,
                    "estimated_hourly_cost_delta_usd": -0.036,
                    "estimated_monthly_cost_delta_usd": -26.28,
                    "savings_pct": 50.0,
                    "vcpu_delta": -2,
                    "memory_mib_delta": -4096,
                    "per_job_estimated_savings_usd": 0.006 if is_job else None,
                    "reasons": ["Observed CPU and RAM fit comfortably on small."],
                    "resize_action": None
                    if is_job
                    else {
                        "method": "PATCH",
                        "path": "/api/v1/sandboxes/sbx-1/resize",
                        "target_size": "small",
                        "cli_command": "ring0 resize sbx-1 --size small",
                    },
                    "gha_label_hint": "runs-on: [self-hosted, ring0, ring0-small]" if is_job else None,
                }
            raise AssertionError(f"unexpected request {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            dbg = self.client.debug_gha_job(
                "ghaj-1",
                name="ci-debug-1",
                size="small",
                ttl_secs=7200,
                include_snapshot=True,
            )
            self.assertEqual(dbg.sandbox.id, "sbx-dbg-ci")
            self.assertTrue(dbg.secret_free)
            self.assertEqual(dbg.debug_metadata_path, "/root/.ring0-ci-debug.json")
            self.assertEqual(dbg.verification.github_run_id, 42)

            sbx_rs = self.client.get_sandbox_right_sizing("sbx-1", range="24h")
            self.assertEqual(sbx_rs.recommendation, "downsize")
            self.assertEqual(sbx_rs.recommended_size, "small")
            self.assertAlmostEqual(sbx_rs.estimated_monthly_savings_usd, 26.28)
            assert sbx_rs.resize_action is not None
            self.assertEqual(sbx_rs.resize_action.path, "/api/v1/sandboxes/sbx-1/resize")

            job_rs = self.client.get_gha_job_right_sizing("ghaj-1")
            self.assertEqual(job_rs.target_kind, "gha_job")
            self.assertEqual(job_rs.gha_label_hint, "runs-on: [self-hosted, ring0, ring0-small]")

        self.assertEqual(calls[0][0], "POST")
        self.assertEqual(calls[0][1], "/integrations/github-actions/jobs/ghaj-1/debug")
        self.assertEqual(calls[1][1], "/sandboxes/sbx-1/right-sizing")
        self.assertEqual(calls[1][2], {"range": "24h"})
        self.assertEqual(calls[2][1], "/integrations/github-actions/jobs/ghaj-1/right-sizing")


    def test_l7_rules_json_body_secret_lifecycle_grace_and_wait_run(self) -> None:
        from unittest.mock import patch
        from ring0_sdk import CredentialRule, L7Rule, NetworkPolicy

        calls: list[dict[str, Any]] = []

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            headers: Any = None,
            timeout: Any = None,
            expect_empty: bool = False,
        ) -> Any:
            calls.append(
                {
                    "method": method,
                    "path": path,
                    "body": body,
                    "query": query,
                    "timeout": timeout,
                }
            )
            if method == "POST" and path == "/sandboxes":
                return {
                    "id": "sbx-l7",
                    "size": "micro",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-l7",
                    "preview_base_url": "https://on.ring0.run/s/sbx-l7",
                    "idle_hibernate_secs": 0,
                    "hard_ttl_secs": 86400,
                    "pre_hibernate_grace_secs": body.get("pre_hibernate_grace_secs", 0),
                    "pre_delete_grace_secs": body.get("pre_delete_grace_secs", 0),
                    "network_policy": body.get("network_policy"),
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            if method == "PATCH" and path == "/sandboxes/sbx-l7":
                return {
                    "id": "sbx-l7",
                    "size": "micro",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-l7",
                    "preview_base_url": "https://on.ring0.run/s/sbx-l7",
                    "idle_hibernate_secs": 0,
                    "hard_ttl_secs": 86400,
                    "pre_hibernate_grace_secs": body.get("pre_hibernate_grace_secs", 0),
                    "pre_delete_grace_secs": body.get("pre_delete_grace_secs", 0),
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            if method == "POST" and path == "/sandboxes/sbx-l7/runs":
                return {
                    "run_id": "run-l7-1",
                    "sandbox_id": "sbx-l7",
                    "cmd": body["cmd"],
                    "cwd": "/workspace",
                    "state": "running",
                    "exit_code": None,
                    "started_at_unix": 1700000000,
                    "finished_at_unix": None,
                    "duration_ms": 0,
                    "total_bytes": 0,
                    "retained_from_offset": 0,
                    "truncated": False,
                    "error": None,
                    "output_retention_bytes": 16777216,
                    "output_retention_secs": 86400,
                    "callback_url": body.get("callback_url"),
                }
            if method == "POST" and path == "/sandboxes/sbx-l7/runs/run-l7-1/wait":
                return {
                    "run_id": "run-l7-1",
                    "sandbox_id": "sbx-l7",
                    "cmd": "echo hi",
                    "cwd": "/workspace",
                    "state": "exited",
                    "exit_code": 0,
                    "started_at_unix": 1700000000,
                    "finished_at_unix": 1700000001,
                    "duration_ms": 1000,
                    "total_bytes": 3,
                    "retained_from_offset": 0,
                    "truncated": False,
                    "error": None,
                    "output_retention_bytes": 16777216,
                    "output_retention_secs": 86400,
                    "callback_url": "https://hooks.example.com/run",
                }
            raise AssertionError(f"unexpected request {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            pol = NetworkPolicy(
                outbound="allow",
                allow_domains=["api.example.com"],
                credentials=[
                    CredentialRule(
                        domain="api.example.com",
                        header_name="Authorization",
                        placeholder="RING0_KEY",
                        secret_ref="vault:api_key",
                        inject_in_json_body=True,
                    )
                ],
                l7_rules=[
                    L7Rule(
                        id="deny-admin",
                        action="deny",
                        domain="api.example.com",
                        methods=["GET"],
                        negate_methods=True,
                        path_prefix="/admin",
                        deny_status=403,
                        deny_reason="admin writes blocked",
                    )
                ],
            )
            sbx = self.client.create_sandbox(
                name="l7-py",
                pre_hibernate_grace_secs=25,
                pre_delete_grace_secs=12,
                network_policy=pol,
            )
            self.assertEqual(sbx.pre_hibernate_grace_secs, 25)
            self.assertEqual(sbx.pre_delete_grace_secs, 12)
            assert sbx.network_policy is not None
            self.assertEqual(sbx.network_policy.l7_rules[0].id, "deny-admin")
            self.assertTrue(sbx.network_policy.credentials[0].inject_in_json_body)

            patched = self.client.update_sandbox(
                "sbx-l7", pre_hibernate_grace_secs=60, pre_delete_grace_secs=15
            )
            self.assertEqual(patched.pre_hibernate_grace_secs, 60)
            self.assertEqual(patched.pre_delete_grace_secs, 15)

            run = self.client.start_run(
                "sbx-l7",
                "echo hi",
                callback_url="https://hooks.example.com/run",
                callback_secret="vault:hook_secret",
            )
            self.assertEqual(run.callback_url, "https://hooks.example.com/run")

            waited = self.client.wait_run("sbx-l7", "run-l7-1", timeout_secs=20)
            self.assertEqual(waited.state, "exited")
            self.assertEqual(waited.exit_code, 0)

        wait_calls = [c for c in calls if c["path"] == "/sandboxes/sbx-l7/runs/run-l7-1/wait"]
        self.assertEqual(len(wait_calls), 1)
        self.assertEqual(wait_calls[0]["query"], {"timeout_secs": 20})
        self.assertGreaterEqual(wait_calls[0]["timeout"], 35.0)


    def test_named_sandboxes_otel_config_and_traceparent_hooks(self) -> None:
        from ring0_sdk import (
            NamedSandboxResult,
            OtelExporterConfig,
            OtelTestResult,
            Ring0Client,
            Ring0Error,
            format_traceparent,
            generate_traceparent,
            is_valid_traceparent,
            parse_traceparent,
        )

        # 1. W3C traceparent helpers
        gen = generate_traceparent()
        gen_tp = str(gen["traceparent"])
        self.assertTrue(is_valid_traceparent(gen_tp))
        parsed = parse_traceparent(gen_tp)
        assert parsed is not None
        self.assertEqual(parsed["version"], "00")
        self.assertEqual(len(parsed["trace_id"]), 32)
        self.assertEqual(len(parsed["span_id"]), 16)
        self.assertEqual(
            format_traceparent(parsed["trace_id"], parsed["span_id"], True),
            gen_tp,
        )
        self.assertFalse(is_valid_traceparent("00-00000000000000000000000000000000-0123456789abcdef-01"))
        self.assertFalse(is_valid_traceparent("00-0123456789abcdef0123456789abcdef-0000000000000000-01"))
        self.assertFalse(is_valid_traceparent("bad-header"))

        # 2. Callable tracer hook + traceparent propagation + named sandbox & OTel CRUD
        recorded: list[dict[str, Any]] = []
        spans: list[dict[str, Any]] = []
        parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

        client = Ring0Client(
            api_key="r0_test",
            api_url="https://api.ring0.test",
            otel_enabled=True,
            traceparent=parent_tp,
            tracer=lambda span: spans.append(span),
        )

        base_sbx = _sample_sandbox(
            id="sbx-named-py",
            name="pr-42-agent",
            external_id="pr-42-agent",
            ttl_warning_secs=300,
        )

        class _FakeResp:
            def __init__(self, payload: Any, status: int = 200) -> None:
                self._raw = json.dumps(payload).encode("utf-8")
                self.status = status
                self.headers = {"content-type": "application/json"}

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

        def _fake_open(req: Any, timeout: float | None = None) -> _FakeResp:
            method = req.get_method()
            path = urllib.parse.urlparse(req.full_url).path
            tp = req.get_header("Traceparent")
            raw_body = req.data.decode("utf-8") if req.data else None
            body = json.loads(raw_body) if raw_body else None
            recorded.append({"method": method, "path": path, "traceparent": tp, "body": body})

            if method == "PUT" and path == "/api/v1/sandboxes/named/pr-42-agent":
                return _FakeResp({"sandbox": base_sbx, "created": True, "woken": False, "wake_ms": None}, 201)
            if method == "GET" and path == "/api/v1/sandboxes/named/pr-42-agent":
                return _FakeResp(base_sbx)
            if method == "POST" and path == "/api/v1/sandboxes":
                return _FakeResp(base_sbx, 201)
            if method == "PATCH" and path == "/api/v1/sandboxes/sbx-named-py":
                return _FakeResp({**base_sbx, "ttl_warning_secs": 180})
            if method == "POST" and path == "/api/v1/sandboxes/sbx-named-py/commands":
                return _FakeResp({"exit_code": 0, "stdout": "ok\n", "stderr": "", "duration_ms": 5, "truncated": False})
            if path == "/api/v1/observability/otel" and method in ("GET", "PUT"):
                return _FakeResp(
                    {
                        "configured": True,
                        "enabled": True,
                        "endpoint_url": "https://otlp.example.com/v1/traces",
                        "header_keys": ["x-api-key"],
                        "headers_preview": {"x-api-key": "••••"},
                        "auth_secret_ref": "OTEL_TOKEN",
                        "include_events": ["sandbox.lifecycle", "exec"],
                        "available_events": ["sandbox.lifecycle", "exec", "dlp.block"],
                        "plan_eligible": True,
                        "exported_count": 1,
                        "dropped_count": 0,
                        "updated_at": "2026-12-24T00:00:00Z",
                    }
                )
            if method == "POST" and path == "/api/v1/observability/otel/test":
                return _FakeResp(
                    {
                        "delivered": True,
                        "http_status": 200,
                        "latency_ms": 14,
                        "endpoint_url": "https://otlp.example.com/v1/traces",
                        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                        "span_id": "1122334455667788",
                        "error": None,
                    }
                )
            if method == "DELETE" and path == "/api/v1/observability/otel":
                return _FakeResp({"deleted": True})
            raise AssertionError(f"Unhandled request {method} {path}")

        with mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=_fake_open):
            named = client.get_or_create_sandbox(
                "pr-42-agent",
                size="small",
                auto_wake=True,
                ttl_warning_secs=300,
            )
            self.assertIsInstance(named, NamedSandboxResult)
            self.assertTrue(named.created)
            self.assertEqual(named.sandbox.id, "sbx-named-py")
            self.assertEqual(named.sandbox.external_id, "pr-42-agent")

            looked_up = client.get_named_sandbox("pr-42-agent")
            self.assertEqual(looked_up.id, "sbx-named-py")

            client.create_sandbox(
                external_id="pr-42-agent",
                on_conflict="wake_or_return",
                ttl_warning_secs=300,
            )
            self.assertEqual(recorded[-1]["body"]["external_id"], "pr-42-agent")
            self.assertEqual(recorded[-1]["body"]["on_conflict"], "wake_or_return")
            self.assertEqual(recorded[-1]["body"]["ttl_warning_secs"], 300)

            upd = client.update_sandbox("sbx-named-py", ttl_warning_secs=180)
            self.assertEqual(upd.ttl_warning_secs, 180)

            client.exec("sbx-named-py", "echo hi")

            cfg = client.set_otel_config(
                enabled=True,
                endpoint_url="https://otlp.example.com/v1/traces",
                headers={"x-api-key": "secret"},
                auth_secret_ref="OTEL_TOKEN",
                include_events=["sandbox.lifecycle", "exec"],
            )
            self.assertIsInstance(cfg, OtelExporterConfig)
            self.assertTrue(cfg.configured)
            self.assertTrue(client.get_otel_config().enabled)
            test_res = client.test_otel_config()
            self.assertIsInstance(test_res, OtelTestResult)
            self.assertTrue(test_res.delivered)
            self.assertTrue(client.delete_otel_config()["deleted"])

        for rec in recorded:
            tp = rec["traceparent"]
            self.assertIsNotNone(tp)
            self.assertTrue(is_valid_traceparent(tp))
            p = parse_traceparent(tp)
            assert p is not None
            self.assertEqual(p["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736")

        put_span = next(s for s in spans if s["name"] == "ring0.PUT /sandboxes/named/pr-42-agent")
        self.assertEqual(put_span["attributes"].get("ring0.sandbox_id"), "sbx-named-py")
        self.assertEqual(put_span["parent_span_id"], "00f067aa0ba902b7")
        exec_span = next(s for s in spans if s["name"] == "ring0.POST /sandboxes/sbx-named-py/commands")
        self.assertEqual(exec_span["attributes"].get("ring0.sandbox_id"), "sbx-named-py")

        # 3. Duck-typed OpenTelemetry tracer with start_span()
        duck_spans: list[dict[str, Any]] = []

        class _DuckSpan:
            def __init__(self, name: str, attributes: dict[str, Any] | None = None) -> None:
                self.rec = {"name": name, "attrs": dict(attributes or {}), "ended": False}
                duck_spans.append(self.rec)

            def set_attribute(self, key: str, value: Any) -> None:
                self.rec["attrs"][key] = value

            def end(self) -> None:
                self.rec["ended"] = True

        class _DuckTracer:
            def start_span(self, name: str, attributes: dict[str, Any] | None = None) -> _DuckSpan:
                return _DuckSpan(name, attributes)

        duck_client = Ring0Client(
            api_key="r0_test",
            api_url="https://api.ring0.test",
            tracer=_DuckTracer(),
        )
        with mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=_fake_open):
            duck_client.exec("sbx-named-py", "true")
        self.assertEqual(len(duck_spans), 1)
        self.assertTrue(duck_spans[0]["ended"])
        self.assertEqual(duck_spans[0]["attrs"]["ring0.sandbox_id"], "sbx-named-py")

        # 4. Path traversal protection on named slugs
        with self.assertRaises(Ring0Error) as ctx:
            client.get_or_create_sandbox("../evil")
        self.assertEqual(ctx.exception.code, "invalid_argument")
        with self.assertRaises(Ring0Error) as ctx:
            client.get_named_sandbox("../evil")
        self.assertEqual(ctx.exception.code, "invalid_argument")




    def test_sandbox_labels_and_post_delete_usage_attribution(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any, Any]] = []

        def fake_request(method: str, path: str, *, body: Any = None, query: Any = None, **kwargs: Any) -> Any:
            calls.append((method, path, body, query))
            if method == "POST" and path == "/sandboxes":
                return {
                    "id": "sbx-py-1",
                    "size": "default",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-py-1",
                    "preview_base_url": "https://on.ring0.run/s/sbx-py-1",
                    "idle_hibernate_secs": 1800,
                    "hard_ttl_secs": 86400,
                    "labels": body.get("labels", {}),
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            if method == "PATCH" and path == "/sandboxes/sbx-py-1":
                return {
                    "id": "sbx-py-1",
                    "size": "default",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-py-1",
                    "preview_base_url": "https://on.ring0.run/s/sbx-py-1",
                    "idle_hibernate_secs": 1800,
                    "hard_ttl_secs": 86400,
                    "labels": body.get("labels", {}),
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            if method == "POST" and path == "/sandboxes/sbx-py-1/fork":
                return {
                    "id": "sbx-py-2",
                    "size": "default",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 2,
                    "node_id": "n-1",
                    "ssh_command": "ring0 ssh sbx-py-2",
                    "preview_base_url": "https://on.ring0.run/s/sbx-py-2",
                    "idle_hibernate_secs": 1800,
                    "hard_ttl_secs": 86400,
                    "labels": {"team": "ml", "env": "staging"},
                    "last_state_change_unix": 0,
                    "created_at": "2026-12-24T00:01:00Z",
                }
            if method == "GET" and path == "/sandboxes":
                return []
            if method == "GET" and path == "/billing/usage":
                return {
                    "org_id": "org_default",
                    "from": "2026-11-24T00:00:00Z",
                    "to": "2026-12-24T00:00:00Z",
                    "from_unix": 1795400000,
                    "to_unix": 1798000000,
                    "group_by": "label:team",
                    "retention_days": 90,
                    "sandbox_count": 2,
                    "active_sandbox_count": 1,
                    "deleted_sandbox_count": 1,
                    "total_running_secs": 900,
                    "total_compute_cost_nanodollars": 18000000,
                    "total_compute_cost_usd": 0.018,
                    "total_llm_spend_microdollars": 750000,
                    "total_llm_cost_usd": 0.75,
                    "total_cost_usd": 0.768,
                    "groups": [
                        {
                            "key": "ml",
                            "sandbox_count": 2,
                            "active_sandbox_count": 1,
                            "deleted_sandbox_count": 1,
                            "running_secs": 900,
                            "compute_cost_nanodollars": 18000000,
                            "compute_cost_usd": 0.018,
                            "llm_spend_microdollars": 750000,
                            "llm_cost_usd": 0.75,
                            "total_cost_usd": 0.768,
                        }
                    ],
                    "top_spenders": [],
                    "available_label_keys": ["env", "team"],
                }
            if method == "GET" and path == "/billing/usage/sandboxes/sbx-py-1":
                return {
                    "sandbox_id": "sbx-py-1",
                    "org_id": "org_default",
                    "sandbox_name": "worker-1",
                    "size": "default",
                    "region": "us-east",
                    "state": "destroyed",
                    "deleted": True,
                    "labels": {"team": "ml", "env": "prod"},
                    "created_at": "2026-12-24T00:00:00Z",
                    "destroyed_at": "2026-12-24T00:15:00Z",
                    "updated_at": "2026-12-24T00:15:00Z",
                    "running_secs": 900,
                    "compute_cost_nanodollars": 18000000,
                    "compute_cost_usd": 0.018,
                    "llm_spend_microdollars": 750000,
                    "llm_cost_usd": 0.75,
                    "total_cost_usd": 0.768,
                    "llm_input_tokens": 5000,
                    "llm_output_tokens": 2000,
                    "llm_cache_read_tokens": 500,
                    "llm_requests": 6,
                    "llm_spend_by_model_usd": {"claude-sonnet-4-5": 0.75},
                    "retention_days": 90,
                }
            raise AssertionError(f"unexpected call: {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            sbx = self.client.create_sandbox(labels={"team": "ml", "env": "dev"})
            self.assertEqual(sbx.labels, {"team": "ml", "env": "dev"})
            patched = self.client.update_sandbox("sbx-py-1", labels={"team": "ml", "env": "prod"})
            self.assertEqual(patched.labels, {"team": "ml", "env": "prod"})
            forked = self.client.fork_sandbox("sbx-py-1", labels={"env": "staging"})
            self.assertEqual(forked.labels, {"team": "ml", "env": "staging"})
            self.client.list_sandboxes(label=["team:ml", "env:prod"], label_key="team")
            self.assertEqual(calls[3][3]["label"], ["team:ml", "env:prod"])
            self.assertEqual(calls[3][3]["label_key"], "team")
            usage = self.client.get_billing_usage(
                from_at="2026-11-24T00:00:00Z",
                to_at="2026-12-24T00:00:00Z",
                group_by="label:team",
                label="team:ml",
                include_deleted=True,
                limit=25,
            )
            self.assertEqual(usage.group_by, "label:team")
            self.assertEqual(usage.deleted_sandbox_count, 1)
            self.assertAlmostEqual(usage.total_cost_usd, 0.768)
            detail = self.client.get_sandbox_usage("sbx-py-1")
            self.assertTrue(detail.deleted)
            self.assertEqual(detail.labels, {"team": "ml", "env": "prod"})
            self.assertAlmostEqual(detail.llm_cost_usd, 0.75)

    def test_sandbox_scoped_keys_self_and_attenuate(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            expect_empty: bool = False,
            **kwargs: Any,
        ) -> Any:
            calls.append({"method": method, "path": path, "body": body, "query": query})
            if method == "POST" and path == "/api-keys":
                return {
                    "id": "key-parent",
                    "org_id": "org-1",
                    "name": "session-parent",
                    "key": "ring0_test_parent_dummy",
                    "key_prefix": "ring0_test_parent",
                    "plan": "pro",
                    "scopes": ["sandboxes:read", "sandboxes:operate"],
                    "sandbox_ids": ["sbx-a", "sbx-b"],
                    "attenuation_depth": 0,
                    "created_at": "2026-12-24T00:00:00Z",
                    "expires_at": "2026-12-31T00:00:00Z",
                    "expires_at_unix": 1798675200,
                    "auto_scope_mode": "static",
                }
            if method == "GET" and path == "/api-keys/self":
                return {
                    "id": "key-parent",
                    "org_id": "org-1",
                    "name": "session-parent",
                    "key_prefix": "ring0_test_parent",
                    "scopes": ["sandboxes:read", "sandboxes:operate"],
                    "sandbox_ids": ["sbx-a", "sbx-b"],
                    "active": True,
                    "created_at": "2026-12-24T00:00:00Z",
                    "expires_at": "2026-12-31T00:00:00Z",
                    "expires_at_unix": 1798675200,
                    "parent_key_id": None,
                    "attenuation_depth": 0,
                    "auto_scope_status": "static",
                    "auto_scope_mode": "static",
                }
            if method == "POST" and path == "/api-keys/attenuate":
                return {
                    "id": "key-child",
                    "org_id": "org-1",
                    "name": "ide-child",
                    "key": "ring0_test_child_dummy",
                    "key_prefix": "ring0_test_child",
                    "plan": "pro",
                    "scopes": ["sandboxes:read"],
                    "sandbox_ids": ["sbx-a"],
                    "parent_key_id": "key-parent",
                    "attenuation_depth": 1,
                    "created_at": "2026-12-24T00:00:00Z",
                    "expires_at": "2026-12-24T00:15:00Z",
                    "expires_at_unix": 1798071300,
                    "auto_scope_mode": "static",
                }
            if method == "DELETE" and path.startswith("/api-keys/key-parent"):
                return None
            raise AssertionError(f"unexpected call: {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            created = self.client.create_api_key(
                name="session-parent",
                scopes=["sandboxes:read", "sandboxes:operate"],
                sandbox_ids=["sbx-a", "sbx-b"],
                expires_in_days=7,
            )
            self.assertEqual(created.sandbox_ids, ["sbx-a", "sbx-b"])
            self.assertEqual(calls[0]["body"]["sandbox_ids"], ["sbx-a", "sbx-b"])

            self_key = self.client.get_self_api_key()
            self.assertEqual(self_key.id, "key-parent")
            self.assertEqual(self_key.auto_scope_status, "static")
            self.assertEqual(self_key.sandbox_ids, ["sbx-a", "sbx-b"])

            child = self.client.attenuate_api_key(
                name="ide-child",
                scopes=["sandboxes:read"],
                sandbox_ids=["sbx-a"],
                expires_in_secs=900,
            )
            self.assertEqual(child.parent_key_id, "key-parent")
            self.assertEqual(child.attenuation_depth, 1)
            self.assertEqual(child.sandbox_ids, ["sbx-a"])
            self.assertEqual(
                calls[2]["body"],
                {
                    "name": "ide-child",
                    "scopes": ["sandboxes:read"],
                    "sandbox_ids": ["sbx-a"],
                    "expires_in_secs": 900,
                },
            )

            self.client.revoke_api_key("key-parent", cascade=False)
            self.assertEqual(calls[3]["path"], "/api-keys/key-parent")
            self.assertEqual(calls[3]["query"], {"cascade": "false"})
    def test_byo_upstream_proxy_and_oidc_workload_identity_wif(self) -> None:
        from unittest.mock import patch
        from ring0_sdk import NetworkPolicy, UpstreamProxyConfig

        calls: list[dict[str, Any]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            calls.append({"method": method, "path": path, "kwargs": kwargs})
            if method == "POST" and path == "/sandboxes/sbx-1/network-policy/test-upstream":
                return {
                    "ok": True,
                    "scheme": "socks5s",
                    "host": "egress.corp.example",
                    "port": 1080,
                    "resolved_ip": "203.0.113.10",
                    "latency_ms": 11,
                    "tls_verified": True,
                    "auth_tested": True,
                }
            if method == "POST" and path == "/sandboxes/sbx-1/oidc-token":
                return {
                    "token": "eyJ.mock.es256",
                    "issuer": "https://api.ring0.run",
                    "subject": "org:org-1:sandbox:agent-1",
                    "audience": "sts.amazonaws.com",
                    "kid": "es256-01",
                    "alg": "ES256",
                    "execution_id": "exec-1",
                    "expires_at_unix": 1900000000,
                    "jwks_uri": "https://api.ring0.run/.well-known/jwks.json",
                }
            if method == "GET" and path == "/.well-known/jwks.json":
                return {
                    "keys": [
                        {
                            "kty": "EC",
                            "use": "sig",
                            "alg": "ES256",
                            "kid": "es256-01",
                            "crv": "P-256",
                            "x": "x",
                            "y": "y",
                        }
                    ]
                }
            if method == "GET" and path == "/auth/oidc-trust-bindings":
                return []
            if method == "POST" and path == "/auth/oidc-trust-bindings":
                return {
                    "id": "oidc_01",
                    "org_id": "org-1",
                    "name": "gha-deploy",
                    "issuer": "https://token.actions.githubusercontent.com",
                    "audience": "https://api.ring0.run",
                    "subject_pattern": "repo:acme/*:ref:refs/heads/main",
                    "claim_match": {"repository_owner": "acme"},
                    "granted_scopes": ["sandboxes:read", "sandboxes:exec"],
                    "max_ttl_secs": 900,
                    "enabled": True,
                    "created_at_unix": 1700000000,
                }
            if method == "DELETE" and path == "/auth/oidc-trust-bindings/oidc_01":
                return None
            if method == "POST" and path == "/auth/oidc/exchange":
                return {
                    "access_token": "r0_wif_shortlived",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at_unix": 1900000600,
                    "org_id": "org-1",
                    "binding_id": "oidc_01",
                    "binding_name": "gha-deploy",
                    "issuer": "https://token.actions.githubusercontent.com",
                    "subject": "repo:acme/app:ref:refs/heads/main",
                    "scopes": ["sandboxes:read", "sandboxes:exec"],
                }
            raise AssertionError(f"unexpected call {method} {path}")

        policy = NetworkPolicy(
            outbound="allow",
            allow_domains=["api.openai.com"],
            upstream_proxy=UpstreamProxyConfig(
                url="socks5s://egress.corp.example:1080",
                username="corp-agent",
                auth_secret_ref="secret:CORP_PROXY_PASS",
                bypass_domains=["internal.corp"],
                attach_sandbox_id_header=True,
            ),
        )
        roundtrip = NetworkPolicy.from_dict(policy.to_dict())
        self.assertIsNotNone(roundtrip.upstream_proxy)
        assert isinstance(roundtrip.upstream_proxy, UpstreamProxyConfig)
        self.assertEqual(roundtrip.upstream_proxy.url, "socks5s://egress.corp.example:1080")
        self.assertTrue(roundtrip.upstream_proxy.attach_sandbox_id_header)

        with patch.object(self.client, "_request", side_effect=fake_request):
            probe = self.client.test_upstream_proxy(
                "sbx-1",
                upstream_proxy=policy.upstream_proxy,
                timeout_secs=5,
            )
            self.assertTrue(probe.ok)
            self.assertEqual(probe.scheme, "socks5s")

            minted = self.client.mint_sandbox_oidc_token(
                "sbx-1", audience="sts.amazonaws.com", ttl_secs=300
            )
            self.assertEqual(minted.alg, "ES256")

            jwks = self.client.get_oidc_jwks()
            self.assertEqual(len(jwks.keys), 1)
            self.assertEqual(jwks.keys[0].kid, "es256-01")

            self.assertEqual(self.client.list_oidc_trust_bindings(), [])
            binding = self.client.create_oidc_trust_binding(
                name="gha-deploy",
                issuer="https://token.actions.githubusercontent.com",
                audience="https://api.ring0.run",
                subject_pattern="repo:acme/*:ref:refs/heads/main",
                claim_match={"repository_owner": "acme"},
                granted_scopes=["sandboxes:read", "sandboxes:exec"],
                max_ttl_secs=900,
            )
            self.assertEqual(binding.id, "oidc_01")

            exchanged = self.client.exchange_oidc_token(
                binding_id="oidc_01", token="eyJ.upstream.jwt", ttl_secs=600
            )
            self.assertEqual(exchanged.access_token, "r0_wif_shortlived")
            self.client.delete_oidc_trust_binding("oidc_01")

        self.assertEqual(calls[2]["kwargs"].get("auth"), False)
        self.assertEqual(calls[5]["kwargs"].get("auth"), False)

    def test_preview_ports_crud(self) -> None:
        from unittest.mock import patch

        calls: list[dict[str, Any]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
            calls.append({"method": method, "path": path, "body": kwargs.get("body")})
            if method == "GET" and path == "/sandboxes/sbx-pp/preview-ports":
                return {
                    "sandbox_id": "sbx-pp",
                    "preview_ports": [
                        {
                            "port": 3000,
                            "auth_mode": "password",
                            "has_password": True,
                            "has_key": False,
                            "preview_url": "https://sbx-pp-3000.on.ring0.run",
                            "updated_at_unix": 1750000000,
                        }
                    ],
                }
            if method == "PUT" and path == "/sandboxes/sbx-pp/preview-ports":
                return {
                    "sandbox_id": "sbx-pp",
                    "preview_ports": [
                        {
                            "port": 3000,
                            "auth_mode": "key",
                            "has_password": False,
                            "has_key": True,
                            "key_prefix": "r0pk_deadbeef...",
                            "preview_url": "https://sbx-pp-3000.on.ring0.run",
                            "updated_at_unix": 1750000001,
                        }
                    ],
                    "created_keys": [
                        {
                            "port": 3000,
                            "key": "r0pk_deadbeef0123456789abcdef01234567",
                            "key_prefix": "r0pk_deadbeef...",
                        }
                    ],
                }
            if method == "DELETE" and path == "/sandboxes/sbx-pp/preview-ports/3000":
                return {
                    "sandbox_id": "sbx-pp",
                    "deleted_port": 3000,
                    "preview_ports": [],
                }
            raise AssertionError(f"unexpected request {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            listed = self.client.list_preview_ports("sbx-pp")
            self.assertEqual(listed.sandbox_id, "sbx-pp")
            self.assertEqual(len(listed.preview_ports), 1)
            self.assertEqual(listed.preview_ports[0].auth_mode, "password")

            updated = self.client.set_preview_ports(
                "sbx-pp",
                [{"port": 3000, "auth_mode": "key"}],
            )
            self.assertEqual(len(updated.preview_ports), 1)
            self.assertEqual(updated.preview_ports[0].auth_mode, "key")
            self.assertEqual(len(updated.created_keys), 1)
            self.assertTrue(updated.created_keys[0].key.startswith("r0pk_"))

            deleted = self.client.delete_preview_port("sbx-pp", 3000)
            self.assertEqual(deleted.deleted_port, 3000)
            self.assertEqual(deleted.preview_ports, [])

        self.assertEqual(
            [(c["method"], c["path"]) for c in calls],
            [
                ("GET", "/sandboxes/sbx-pp/preview-ports"),
                ("PUT", "/sandboxes/sbx-pp/preview-ports"),
                ("DELETE", "/sandboxes/sbx-pp/preview-ports/3000"),
            ],
        )

    def test_exchange_oidc_token_requires_binding_id_and_named_sandbox_forwards_safety_fields(self) -> None:
        from unittest.mock import patch

        with self.assertRaises(TypeError):
            self.client.exchange_oidc_token(token="eyJ.upstream.jwt")  # type: ignore[call-arg]

        with self.assertRaises(Ring0Error) as ctx:
            self.client.exchange_oidc_token(binding_id="   ", token="eyJ.upstream.jwt")
        self.assertEqual(ctx.exception.code, "invalid_argument")

        captured: dict[str, Any] = {}

        def fake_request(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
            captured["method"] = method
            captured["path"] = path
            captured["body"] = kwargs.get("body")
            return {
                "sandbox": {
                    "id": "sbx-named-py",
                    "name": "named-py",
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "node-1",
                    "guest_ip": "10.0.0.9",
                    "ssh_command": "ring0 ssh sbx-named-py",
                    "preview_base_url": "https://on.ring0.run/s/sbx-named-py",
                    "idle_hibernate_secs": 300,
                    "hard_ttl_secs": 3600,
                    "last_state_change_unix": 1700000000,
                    "created_at": "2026-01-01T00:00:00Z",
                },
                "created": True,
                "woken": False,
                "wake_ms": 0,
            }

        with patch.object(self.client, "_request", side_effect=fake_request):
            self.client.get_or_create_sandbox(
                "named-py",
                secrets=["OPENAI_API_KEY"],
                max_compute_cost_usd=5.0,
                compute_cost_action="hibernate",
                ephemeral=True,
                pre_hibernate_grace_secs=20,
                pre_delete_grace_secs=40,
                labels={"team": "ml"},
            )
        self.assertEqual(captured["body"]["secrets"], ["OPENAI_API_KEY"])
        self.assertEqual(captured["body"]["max_compute_cost_usd"], 5.0)
        self.assertEqual(captured["body"]["compute_cost_action"], "hibernate")
        self.assertEqual(captured["body"]["ephemeral"], True)
        self.assertEqual(captured["body"]["pre_hibernate_grace_secs"], 20)
        self.assertEqual(captured["body"]["pre_delete_grace_secs"], 40)
        self.assertEqual(captured["body"]["labels"], {"team": "ml"})

    def test_sleep_ttl_and_api_key_rotation_disable_and_usage(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any]] = []

        def fake_request(method: str, path: str, *, body: Any = None, **kwargs: Any) -> Any:
            calls.append((method, path, body))
            if path == "/sandboxes" and method == "POST":
                return {
                    "id": "sbx-sleep-py",
                    "size": "micro",
                    "region": "us-east",
                    "state": "running",
                    "sleep_ttl_secs": 7200,
                }
            if path == "/sandboxes/sbx-sleep-py/hibernate":
                return {
                    "sandbox": {
                        "id": "sbx-sleep-py",
                        "size": "micro",
                        "region": "us-east",
                        "state": "hibernated",
                        "sleep_ttl_secs": 3600,
                        "sleep_expires_at_unix": 1700003600,
                    },
                    "snapshot_id": "snap-1",
                    "snapshot_ms": 100,
                    "local_nvme_mib": 10,
                    "r2_zstd_mib": 0,
                }
            if path == "/api-keys/k-1/rotate":
                return {
                    "id": "k-1",
                    "org_id": "org-1",
                    "name": "ci",
                    "key": "r0_live_new",
                    "key_prefix": "r0_live_new",
                    "previous_key_prefix": "r0_live_old",
                    "previous_key_expires_at": "2026-01-02T00:00:00Z",
                    "grace_period_secs": 3600,
                    "rotated_at": "2026-01-01T00:00:00Z",
                    "scopes": ["sandboxes:read"],
                    "active": True,
                }
            if path == "/api-keys/k-1" and method == "PATCH":
                return {
                    "id": "k-1",
                    "org_id": "org-1",
                    "name": "paused",
                    "key_prefix": "r0_live_new",
                    "active": False,
                    "disabled_at": "2026-01-01T00:05:00Z",
                }
            if path == "/api-keys/k-1/usage":
                return {
                    "id": "k-1",
                    "org_id": "org-1",
                    "name": "paused",
                    "key_prefix": "r0_live_new",
                    "active": False,
                    "created_at": "2026-01-01T00:00:00Z",
                    "request_count": 14,
                    "previous_key_request_count": 3,
                    "observed_scopes": ["sandboxes:read"],
                    "recent_audit_events_count": 2,
                    "recent_actions": {"api_key.rotated": 1},
                }
            return {"id": "sbx-sleep-py", "size": "micro", "region": "us-east", "state": "running"}

        with patch.object(self.client, "_request", side_effect=fake_request):
            sbx = self.client.create_sandbox(size="micro", sleep_ttl_secs=7200)
            self.assertEqual(sbx.sleep_ttl_secs, 7200)
            self.client.update_sandbox("sbx-sleep-py", sleep_ttl_secs=0)
            hib = self.client.hibernate_sandbox("sbx-sleep-py", sleep_ttl_secs=3600)
            self.assertEqual(hib.sandbox.sleep_expires_at_unix, 1700003600)
            self.client.fork_sandbox("sbx-sleep-py", sleep_ttl_secs=1800)

            rot = self.client.rotate_api_key("k-1", grace_period_secs=3600, expires_in_days=90)
            self.assertEqual(rot.key, "r0_live_new")
            self.assertEqual(rot.previous_key_prefix, "r0_live_old")
            self.assertEqual(rot.grace_period_secs, 3600)

            upd = self.client.update_api_key("k-1", enabled=False, name="paused")
            self.assertFalse(upd.active)
            self.assertEqual(upd.disabled_at, "2026-01-01T00:05:00Z")

            usage = self.client.get_api_key_usage("k-1")
            self.assertEqual(usage.request_count, 14)
            self.assertEqual(usage.previous_key_request_count, 3)
            self.assertEqual(usage.recent_actions["api_key.rotated"], 1)

        self.assertEqual(calls[0][2]["sleep_ttl_secs"], 7200)
        self.assertEqual(calls[1][2]["sleep_ttl_secs"], 0)
        self.assertEqual(calls[2][2]["sleep_ttl_secs"], 3600)
        self.assertEqual(calls[3][2]["sleep_ttl_secs"], 1800)
        self.assertEqual(calls[4][2]["grace_period_secs"], 3600)
        self.assertEqual(calls[5][2]["enabled"], False)

    def test_delete_snapshot_encodes_slash_delimited_ids_and_rejects_traversal(self) -> None:
        from unittest.mock import patch

        recorded_paths: list[str] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            recorded_paths.append(f"{method} {path}")
            return None

        full_id = "ring0/user-snapshots/sbx-6aef061462-29230465@capy-snap-v1"
        with patch.object(self.client, "_request", side_effect=fake_request):
            self.client.delete_snapshot(full_id)
        self.assertEqual(
            recorded_paths[0],
            "DELETE /snapshots/ring0%2Fuser-snapshots%2Fsbx-6aef061462-29230465%40capy-snap-v1",
        )
        for bad in ("ring0/../etc/passwd", "/leading/slash", "ring0//double", "snap?foo=1"):
            with self.assertRaises(Ring0Error):
                self.client.delete_snapshot(bad)

    def test_http_guard_rejects_127_prefix_domains_and_keyless_oidc_exchange(self) -> None:
        from unittest import mock
        from ring0_sdk import client as _client_mod

        # Non-loopback hostnames starting with '127.' must be rejected
        for bad_url in (
            "http://127.example.com",
            "http://127.0.0.1.attacker.tld",
            "http://127.999.0.1",
        ):
            with self.assertRaises(Ring0Error) as ctx:
                Ring0Client(api_url=bad_url, api_key=VALID_KEY)
            self.assertEqual(ctx.exception.code, "insecure_api_url")

        # True loopback hosts remain permitted
        for ok_url in ("http://localhost:8080", "http://127.0.0.1:8080", "http://127.0.0.2:8080", "http://[::1]:8080"):
            c = Ring0Client(api_url=ok_url, api_key=VALID_KEY)
            self.assertEqual(c.api_url, ok_url)

        # Keyless client over plaintext HTTP must refuse OIDC token exchange without opening a socket
        keyless = Ring0Client(api_url="http://api.example.com", api_key="")
        with mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open") as m_open:
            with self.assertRaises(Ring0Error) as ctx:
                keyless.exchange_oidc_token(binding_id="oidc-1", token="eyJ.upstream.jwt")
            self.assertEqual(ctx.exception.code, "insecure_api_url")
            m_open.assert_not_called()

    def test_tracer_exception_does_not_mask_success_or_api_error(self) -> None:
        import io
        from unittest import mock
        from ring0_sdk import client as _client_mod

        calls: list[str] = []

        def broken_tracer(record: dict[str, Any]) -> None:
            calls.append(str(record["status"]))
            raise RuntimeError("tracer sink exploded")

        class _OkResp:
            status = 200

            def __enter__(self) -> "_OkResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps(
                    {"id": "sbx-tracer-ok", "name": "ok", "state": "running", "size": "small", "region": "us-east"}
                ).encode("utf-8")

        traced_client = Ring0Client(
            api_url="http://127.0.0.1:18080",
            api_key=VALID_KEY,
            tracer=broken_tracer,
        )
        with mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", return_value=_OkResp()):
            sbx = traced_client.create_sandbox(name="ok")
        self.assertEqual(sbx.id, "sbx-tracer-ok")
        # _finish_span must run at most once
        self.assertEqual(calls, ["ok"])

        # OTel-like tracer that raises in start_span, set_attribute, record_exception, end, and on_span
        class _BrokenSpan:
            def get_span_context(self) -> Any:
                raise RuntimeError("ctx boom")

            def set_attribute(self, k: str, v: Any) -> None:
                raise RuntimeError("attr boom")

            def record_exception(self, exc: Exception) -> None:
                raise RuntimeError("record boom")

            def end(self) -> None:
                raise RuntimeError("end boom")

        class _BrokenOtelTracer:
            def start_span(self, name: str, attributes: Any = None) -> _BrokenSpan:
                return _BrokenSpan()

            def on_span(self, record: dict[str, Any]) -> None:
                raise RuntimeError("on_span boom")

        otel_client = Ring0Client(
            api_url="http://127.0.0.1:18080",
            api_key=VALID_KEY,
            retry_attempts=1,
            tracer=_BrokenOtelTracer(),
        )
        err_400 = urllib.error.HTTPError(
            "http://127.0.0.1:18080/api/v1/sandboxes",
            400,
            "Bad Request",
            hdrs={},  # type: ignore[arg-type]
            fp=io.BytesIO(json.dumps({"error": "bad_request", "message": "real api error"}).encode("utf-8")),
        )
        with mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=err_400):
            with self.assertRaises(Ring0Error) as ctx:
                otel_client.create_sandbox(name="bad")
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "bad_request")

    def test_http_error_body_read_failure_still_retries_and_wraps_ring0_error(self) -> None:
        import http.client
        from unittest import mock
        from ring0_sdk import client as _client_mod

        class _FailingReadFp:
            closed = False

            def __init__(self, exc: Exception) -> None:
                self._exc = exc

            def read(self) -> bytes:
                raise self._exc

            def close(self) -> None:
                self.closed = True

        class _OkResp:
            status = 200

            def __enter__(self) -> "_OkResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps([]).encode("utf-8")

        client = Ring0Client(
            api_url="http://127.0.0.1:18080",
            api_key=VALID_KEY,
            retry_attempts=2,
            retry_base_secs=0.001,
        )

        # 503 with IncompleteRead on error body retries and succeeds on attempt 2
        err_503_inc = urllib.error.HTTPError(
            "http://127.0.0.1:18080/api/v1/sandboxes",
            503,
            "Service Unavailable",
            hdrs={},  # type: ignore[arg-type]
            fp=_FailingReadFp(http.client.IncompleteRead(b'{"error":"overloaded"')),  # type: ignore[arg-type]
        )
        with (
            mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=[err_503_inc, _OkResp()]) as m_open,
            mock.patch("ring0_sdk.client.time.sleep", side_effect=lambda _: None),
        ):
            self.assertEqual(client.list_sandboxes(), [])
        self.assertEqual(m_open.call_count, 2)

        # Final 503 with TimeoutError while reading error body wraps into Ring0Error with status 503
        err_503_a = urllib.error.HTTPError(
            "http://127.0.0.1:18080/api/v1/sandboxes",
            503,
            "Service Unavailable",
            hdrs={},  # type: ignore[arg-type]
            fp=_FailingReadFp(TimeoutError("socket stalled")),  # type: ignore[arg-type]
        )
        err_503_b = urllib.error.HTTPError(
            "http://127.0.0.1:18080/api/v1/sandboxes",
            503,
            "Service Unavailable",
            hdrs={},  # type: ignore[arg-type]
            fp=_FailingReadFp(ConnectionResetError("reset")),  # type: ignore[arg-type]
        )
        with (
            mock.patch.object(_client_mod._NO_REDIRECT_OPENER, "open", side_effect=[err_503_a, err_503_b]),
            mock.patch("ring0_sdk.client.time.sleep", side_effect=lambda _: None),
        ):
            with self.assertRaises(Ring0Error) as ctx:
                client.list_sandboxes()
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(ctx.exception.code, "http_503")

    def test_wave5_typed_credential_engines_secret_kind_and_metadata(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            calls.append((method, path, kwargs.get("body")))
            if method == "POST":
                return {
                    "id": "sec-py-w5",
                    "name": "AWS_S3",
                    "secret_kind": "aws_sigv4",
                    "engine_metadata": {
                        "region": "us-east-1",
                        "service": "s3",
                        "block_sts_assume_role": True,
                    },
                    "description": "SigV4",
                    "allowed_domains": ["s3.us-east-1.amazonaws.com"],
                    "value_preview": "aws_sigv4:us-east-1/s3",
                    "version": 1,
                    "created_at": "2026-12-26T00:00:00Z",
                    "updated_at": "2026-12-26T00:00:00Z",
                }
            return {
                "id": "sec-py-w5",
                "name": "AWS_S3",
                "secret_kind": "oci_registry",
                "engine_metadata": {"registry_host": "ghcr.io"},
                "description": "OCI",
                "allowed_domains": ["ghcr.io"],
                "value_preview": "oci:ghcr.io",
                "version": 2,
                "created_at": "2026-12-26T00:00:00Z",
                "updated_at": "2026-12-26T00:01:00Z",
            }

        with patch.object(self.client, "_request", side_effect=fake_request):
            created = self.client.create_secret(
                "AWS_S3",
                '{"access_key_id":"AKIAEXAMPLE","secret_access_key":"secret123","region":"us-east-1","service":"s3"}',
                secret_kind="aws_sigv4",
                allowed_domains=["s3.us-east-1.amazonaws.com"],
            )
            self.assertEqual(created.secret_kind, "aws_sigv4")
            self.assertEqual(created.engine_metadata["region"], "us-east-1")
            self.assertEqual(calls[0][2]["secret_kind"], "aws_sigv4")

            rotated = self.client.rotate_secret(
                "AWS_S3",
                value='{"registry_host":"ghcr.io","username":"bot","password_or_token":"pat"}',
                secret_kind="oci_registry",
                allowed_domains=["ghcr.io"],
            )
            self.assertEqual(rotated.secret_kind, "oci_registry")
            self.assertEqual(rotated.engine_metadata["registry_host"], "ghcr.io")
            self.assertEqual(calls[1][2]["secret_kind"], "oci_registry")

        rule = CredentialRule(
            domain="s3.us-east-1.amazonaws.com",
            header_name="",
            placeholder="",
            secret_ref="secret:AWS_S3",
            secret_kind="aws_sigv4",
        )
        as_dict = rule.to_dict()
        self.assertEqual(as_dict["secret_kind"], "aws_sigv4")
        rt = CredentialRule.from_dict(as_dict)
        self.assertEqual(rt.secret_kind, "aws_sigv4")

    def test_delete_secret_does_not_retry_vault_revocation_pending(self) -> None:
        import email.message
        import io
        import urllib.error
        from unittest.mock import patch

        calls = 0

        def fake_open(req: Any, timeout: float = 0.0) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                body = json.dumps({
                    "error": "vault_revocation_pending",
                    "message": "secret 'PROD_KEY' updated in vault, but live policy sync is pending for running sandbox(es) [sbx-1]",
                }).encode("utf-8")
                hdrs = email.message.Message()
                hdrs["Content-Type"] = "application/json"
                hdrs["Should-Retry"] = "true"
                raise urllib.error.HTTPError(
                    req.full_url,
                    503,
                    "Service Unavailable",
                    hdrs,
                    io.BytesIO(body),
                )
            body = json.dumps({
                "error": "not_found",
                "message": "secret 'PROD_KEY' not found",
            }).encode("utf-8")
            hdrs = email.message.Message()
            hdrs["Content-Type"] = "application/json"
            raise urllib.error.HTTPError(
                req.full_url,
                404,
                "Not Found",
                hdrs,
                io.BytesIO(body),
            )

        with patch("ring0_sdk.client._NO_REDIRECT_OPENER.open", side_effect=fake_open):
            with self.assertRaises(Ring0Error) as ctx:
                self.client.delete_secret("PROD_KEY")

        self.assertEqual(calls, 1)
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(ctx.exception.code, "vault_revocation_pending")
        self.assertIsInstance(ctx.exception.body, dict)
        self.assertEqual(ctx.exception.body["error"], "vault_revocation_pending")

    def test_billing_session_url_result_reads_checkout_and_portal_urls_and_rejects_missing(
        self,
    ) -> None:
        from ring0_sdk import BillingSessionUrlResult

        checkout = BillingSessionUrlResult.from_dict(
            {"checkout_url": "https://checkout.stripe.com/cs_live_1", "session_id": "cs_live_1"}
        )
        self.assertEqual(checkout.url, "https://checkout.stripe.com/cs_live_1")
        self.assertEqual(checkout.session_id, "cs_live_1")

        portal = BillingSessionUrlResult.from_dict(
            {"portal_url": "https://billing.stripe.com/bps_live_1"}
        )
        self.assertEqual(portal.url, "https://billing.stripe.com/bps_live_1")
        self.assertIsNone(portal.session_id)

        legacy = BillingSessionUrlResult.from_dict({"url": "https://billing.example.com/fallback"})
        self.assertEqual(legacy.url, "https://billing.example.com/fallback")

        for bad_payload in [{}, {"checkout_url": ""}, {"portal_url": "   "}, {"session_id": "cs_1"}]:
            with self.assertRaises(ValueError):
                BillingSessionUrlResult.from_dict(bad_payload)

    def test_wave5_credential_packs_and_gha_actor_org_runner_group(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, dict[str, Any]]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            calls.append((method, path, dict(kwargs.get("body") or {})))
            if path == "/credential-packs":
                return {
                    "packs": [
                        {
                            "id": "github",
                            "name": "GitHub",
                            "modes": ["ro", "rw"],
                            "default_mode": "ro",
                            "supports_scope": True,
                            "domains": ["api.github.com", "github.com"],
                            "env_vars": ["GH_TOKEN", "GITHUB_TOKEN"],
                            "ready": True,
                            "source": "github_app",
                            "examples": ["github:ro", "github:rw"],
                        }
                    ]
                }
            if path == "/sandboxes":
                return _sample_sandbox(id="sbx-py-packs")
            return {
                "id": "gha-py-w5",
                "onboarding_scope": "org_runner_group",
                "runner_group_name": "ring0-ci",
                "allowed_github_actors": ["alice", "bob"],
            }

        with patch.object(self.client, "_request", side_effect=fake_request):
            disc = self.client.list_credential_packs()
            self.assertEqual(len(disc.packs), 1)
            self.assertTrue(disc.packs[0].ready)
            self.assertEqual(disc.packs[0].source, "github_app")

            self.client.create_sandbox(
                size="micro",
                credential_packs=["github:ro:acme/app", "npm:ro", "oci:ro:ghcr.io"],
            )
            created = self.client.create_github_actions_integration(
                {"name": "Py Org CI", "scope": "org", "owner": "acme"},
                allowed_github_actors=["alice", "bob"],
                onboarding_scope="org_runner_group",
                runner_group_name="ring0-ci",
            )
            self.assertEqual(created["onboarding_scope"], "org_runner_group")
            self.client.update_github_actions_integration(
                "gha-py-w5",
                {},
                allowed_github_actors=["alice"],
                onboarding_scope="org_runner_group",
                runner_group_name="ring0-ci",
            )

        self.assertEqual(calls[0][:2], ("GET", "/credential-packs"))
        self.assertEqual(
            calls[1][2]["credential_packs"],
            ["github:ro:acme/app", "npm:ro", "oci:ro:ghcr.io"],
        )
        self.assertEqual(calls[2][2]["onboarding_scope"], "org_runner_group")
        self.assertEqual(calls[2][2]["allowed_github_actors"], ["alice", "bob"])
        self.assertEqual(calls[3][2]["allowed_github_actors"], ["alice"])

    def test_native_ssh_endpoint_and_vlan_service_grants_crud(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            calls.append((method, path, kwargs.get("body")))
            if method == "GET" and path == "/sandboxes/sbx-ssh1":
                return {
                    "id": "sbx-ssh1",
                    "size": "small",
                    "region": "us-east",
                    "state": "running",
                    "nested_kvm": False,
                    "generation": 1,
                    "node_id": "node-1",
                    "ssh_command": "ring0 ssh sbx-ssh1",
                    "ssh_endpoint": "ssh sbx-ssh1@ssh.ring0.run",
                    "preview_base_url": "https://on.ring0.run/s/sbx-ssh1",
                    "idle_hibernate_secs": 0,
                    "hard_ttl_secs": 86400,
                    "last_state_change_unix": 1700000000,
                    "created_at": "2026-01-01T00:00:00Z",
                }
            if method == "POST" and path == "/vlans/staging/grants":
                b = kwargs.get("body") or {}
                return {
                    "grant": {
                        "id": "vgr-py-1",
                        "org_id": "org-1",
                        "vlan_id": "vlan-staging",
                        "source_sandbox_id": b.get("source_sandbox_id"),
                        "target_sandbox_id": b["target_sandbox_id"],
                        "target_vlan_ip": "10.200.1.11",
                        "target_port": b["target_port"],
                        "protocol": b.get("protocol", "tcp"),
                        "wake_on_connect": b.get("wake_on_connect", True),
                        "label": b.get("label"),
                        "created_at": "2026-01-01T00:00:00Z",
                    },
                    "synced": True,
                }
            if method == "GET" and path == "/vlans/staging/grants":
                return {
                    "vlan_id": "vlan-staging",
                    "grants": [
                        {
                            "id": "vgr-py-1",
                            "org_id": "org-1",
                            "vlan_id": "vlan-staging",
                            "source_sandbox_id": "sbx-api",
                            "target_sandbox_id": "sbx-db",
                            "target_vlan_ip": "10.200.1.11",
                            "target_port": 5432,
                            "protocol": "tcp",
                            "wake_on_connect": True,
                            "label": "pg",
                            "created_at": "2026-01-01T00:00:00Z",
                        }
                    ],
                }
            if method == "DELETE" and path == "/vlans/staging/grants/vgr-py-1":
                return {"deleted": True, "grant_id": "vgr-py-1", "vlan_id": "vlan-staging", "synced": True}
            raise AssertionError(f"unexpected call {method} {path}")

        with patch.object(self.client, "_request", side_effect=fake_request):
            sbx = self.client.get_sandbox("sbx-ssh1")
            self.assertEqual(sbx.ssh_endpoint, "ssh sbx-ssh1@ssh.ring0.run")

            created = self.client.create_vlan_grant(
                "staging",
                target_sandbox_id="sbx-db",
                target_port=5432,
                source_sandbox_id="sbx-api",
                wake_on_connect=True,
                label="pg",
            )
            self.assertEqual(created.id, "vgr-py-1")
            self.assertEqual(created.target_port, 5432)
            self.assertTrue(created.wake_on_connect)

            listed = self.client.list_vlan_grants("staging")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].target_vlan_ip, "10.200.1.11")

            deleted = self.client.delete_vlan_grant("staging", "vgr-py-1")
            self.assertTrue(deleted["deleted"])
            self.assertEqual(deleted["grant_id"], "vgr-py-1")

        self.assertEqual(len(calls), 4)


    def test_wave5_passkeys_and_bounded_approval_leases(self) -> None:
        from unittest.mock import patch

        calls: list[tuple[str, str, Any]] = []

        def fake_request(method: str, path: str, **kwargs: Any) -> Any:
            calls.append((method, path, kwargs.get("body")))
            if method == "GET" and path == "/auth/passkeys":
                return {
                    "passkeys": [
                        {
                            "id": "pk_1",
                            "user_id": "u1",
                            "org_id": "o1",
                            "credential_id": "cid1",
                            "label": "Touch ID",
                            "algorithm": "ES256",
                            "sign_count": 1,
                            "created_at": "2026-12-26T00:00:00Z",
                        }
                    ]
                }
            if method == "POST" and path == "/auth/passkeys/register/start":
                return {"challenge_id": "wac_1", "options": {"challenge": "abc"}}
            if method == "POST" and path == "/auth/passkeys/register/finish":
                return {
                    "passkey": {
                        "id": "pk_1",
                        "user_id": "u1",
                        "org_id": "o1",
                        "credential_id": "cid1",
                        "label": "Touch ID",
                        "algorithm": "ES256",
                        "sign_count": 1,
                        "created_at": "2026-12-26T00:00:00Z",
                    }
                }
            if method == "POST" and path == "/auth/passkeys/step-up/start":
                return {"challenge_id": "wac_2", "approval_id": "apr-1", "options": {"challenge": "def"}}
            if method == "DELETE" and path == "/auth/passkeys/pk_1":
                return {"deleted": True, "id": "pk_1"}
            if method == "POST" and path == "/sandboxes/sbx-1/approvals/apr-1":
                return {
                    "resolved": True,
                    "approval_id": "apr-1",
                    "approved": True,
                    "passkey_verified": True,
                    "passkey_id": "pk_1",
                    "lease_duration": "10m",
                    "lease": {
                        "lease_id": "als_1",
                        "sandbox_id": "sbx-1",
                        "org_id": "o1",
                        "rule_id": "r1",
                        "host": "api.stripe.com",
                        "method": "POST",
                        "path_prefix": "/v1/payouts",
                        "duration_secs": 600,
                        "created_at": "2026-12-26T00:00:00Z",
                        "expires_at": "2026-12-26T00:10:00Z",
                        "granted_by": "user:u1",
                        "passkey_verified": True,
                        "active": True,
                        "remaining_secs": 600,
                    },
                }
            if method == "GET" and path == "/sandboxes/sbx-1/approval-leases":
                return {
                    "sandbox_id": "sbx-1",
                    "leases": [
                        {
                            "lease_id": "als_1",
                            "sandbox_id": "sbx-1",
                            "org_id": "o1",
                            "rule_id": "r1",
                            "host": "api.stripe.com",
                            "method": "POST",
                            "path_prefix": "/v1/payouts",
                            "duration_secs": 600,
                            "created_at": "2026-12-26T00:00:00Z",
                            "expires_at": "2026-12-26T00:10:00Z",
                            "granted_by": "user:u1",
                            "passkey_verified": True,
                            "active": True,
                            "remaining_secs": 595,
                        }
                    ],
                }
            if method == "DELETE" and path == "/sandboxes/sbx-1/approval-leases/als_1":
                return {
                    "revoked": True,
                    "lease": {
                        "lease_id": "als_1",
                        "sandbox_id": "sbx-1",
                        "org_id": "o1",
                        "rule_id": "r1",
                        "host": "api.stripe.com",
                        "method": "POST",
                        "path_prefix": "/v1/payouts",
                        "duration_secs": 600,
                        "created_at": "2026-12-26T00:00:00Z",
                        "expires_at": "2026-12-26T00:10:00Z",
                        "granted_by": "user:u1",
                        "passkey_verified": True,
                        "active": False,
                        "remaining_secs": 0,
                    },
                }
            return {}

        with patch.object(self.client, "_request", side_effect=fake_request):
            pks = self.client.list_passkeys()
            self.assertEqual(len(pks), 1)
            self.assertEqual(pks[0].algorithm, "ES256")
            reg_start = self.client.start_passkey_registration(label="Touch ID")
            self.assertEqual(reg_start["challenge_id"], "wac_1")
            pk_fin = self.client.finish_passkey_registration(
                challenge_id="wac_1",
                credential={"id": "cid1"},
                label="Touch ID",
            )
            self.assertEqual(pk_fin.id, "pk_1")
            step = self.client.start_passkey_step_up(approval_id="apr-1", sandbox_id="sbx-1")
            self.assertEqual(step["challenge_id"], "wac_2")
            res = self.client.resolve_approval(
                "sbx-1",
                "apr-1",
                approved=True,
                lease_duration="10m",
                passkey_assertion={
                    "challenge_id": "wac_2",
                    "credential_id": "cid1",
                    "clientDataJSON": "cd",
                    "authenticatorData": "ad",
                    "signature": "sig",
                },
            )
            self.assertTrue(res.passkey_verified)
            self.assertIsNotNone(res.lease)
            leases = self.client.list_approval_leases("sbx-1")
            self.assertEqual(len(leases), 1)
            rev = self.client.revoke_approval_lease("sbx-1", "als_1")
            self.assertFalse(rev.active)
            deleted = self.client.delete_passkey("pk_1")
            self.assertTrue(deleted["deleted"])
        self.assertEqual(calls[4][2]["lease_duration"], "10m")

    def test_ring0_error_populates_request_id_on_429(self) -> None:
        import io
        from email.message import Message

        def build_http_err(
            status_code: int,
            payload: dict[str, Any],
            headers: dict[str, str],
        ) -> urllib.error.HTTPError:
            hdrs = Message()
            for k, v in headers.items():
                hdrs[k] = v
            return urllib.error.HTTPError(
                "https://api.test/api/v1/sandboxes/sbx-1/fork",
                status_code,
                "Too Many Requests",
                hdrs,
                io.BytesIO(json.dumps(payload).encode("utf-8")),
            )

        client = Ring0Client(api_url="https://api.test", api_key=VALID_KEY, retry_attempts=1)
        with mock.patch.object(
            _client_mod._NO_REDIRECT_OPENER,
            "open",
            side_effect=[
                build_http_err(
                    429,
                    {
                        "error": "resource_exhausted",
                        "message": "compute capacity temporarily unavailable",
                        "retry_after_secs": 30,
                    },
                    {
                        "X-Request-Id": "req_0123456789abcdef01234567",
                        "Retry-After": "30",
                        "Should-Retry": "true",
                    },
                )
            ],
        ):
            with self.assertRaises(Ring0Error) as ctx:
                client.fork_sandbox("sbx-1", name="fork-child")
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "resource_exhausted")
        self.assertEqual(ctx.exception.request_id, "req_0123456789abcdef01234567")
        self.assertEqual(ctx.exception.retry_after_secs, 30.0)
        self.assertIs(ctx.exception.should_retry, True)

        with mock.patch.object(
            _client_mod._NO_REDIRECT_OPENER,
            "open",
            side_effect=[
                build_http_err(
                    429,
                    {"error": "rate_limited", "message": "slow down"},
                    {"Request-Id": "req_fedcba9876543210fedcba98", "Should-Retry": "false"},
                )
            ],
        ):
            with self.assertRaises(Ring0Error) as ctx_fallback:
                client.fork_sandbox("sbx-1")
        self.assertEqual(ctx_fallback.exception.status, 429)
        self.assertEqual(ctx_fallback.exception.request_id, "req_fedcba9876543210fedcba98")

    def test_observability_alarms_and_observe_l7_domains(self) -> None:
        from ring0_sdk import (
            AlarmChannels,
            AlarmCondition,
            AlarmEmailConfig,
            AlarmTarget,
            NetworkPolicy,
            WEBHOOK_EVENTS,
        )

        self.assertIn("alarm.firing", WEBHOOK_EVENTS)
        self.assertIn("alarm.resolved", WEBHOOK_EVENTS)

        policy = NetworkPolicy(
            outbound="allow",
            allow_domains=["api.anthropic.com"],
            observe_l7_domains=["api.anthropic.com"],
        )
        policy_dict = policy.to_dict()
        self.assertEqual(policy_dict["observe_l7_domains"], ["api.anthropic.com"])
        self.assertEqual(
            NetworkPolicy.from_dict(policy_dict).observe_l7_domains,
            ["api.anthropic.com"],
        )

        sample_alarm = {
            "id": "alm_py_1",
            "org_id": "org_1",
            "name": "Inference Heartbeat",
            "description": "Watch Anthropic egress",
            "enabled": True,
            "status": "ok",
            "is_muted": False,
            "target": {"type": "sandbox", "sandbox_id": "sbx-1"},
            "condition": {
                "type": "egress_inactivity",
                "window_secs": 86400,
                "domains": ["api.anthropic.com"],
                "path_prefix": "/v1/messages",
                "require_success": True,
            },
            "when_not_running": "fire_on_unexpected_stop",
            "not_running_grace_secs": 300,
            "startup_grace_secs": 600,
            "repeat_interval_secs": 0,
            "notify_on_resolve": True,
            "channels": {
                "email": {"enabled": True, "recipient_mode": "org_owners"},
                "notify_webhooks": True,
                "notify_slack": False,
            },
            "matched_sandboxes": 1,
            "firing_sandboxes": 0,
            "last_matching_activity_unix": 1700000500,
            "last_evaluated_unix": 1700000600,
            "instances": [
                {
                    "alarm_id": "alm_py_1",
                    "sandbox_id": "sbx-1",
                    "sandbox_name": "agent-1",
                    "sandbox_state": "running",
                    "state": "ok",
                    "baseline_unix": 1700000000,
                    "last_matching_activity_unix": 1700000500,
                    "last_evaluated_unix": 1700000600,
                    "last_window_requests": 17,
                    "last_window_errors": 0,
                    "updated_at_unix": 1700000600,
                }
            ],
            "warnings": [
                {
                    "code": "l7_visibility_required",
                    "message": "Enable observe_l7_domains for api.anthropic.com",
                    "sandbox_id": "sbx-1",
                    "domain": "api.anthropic.com",
                }
            ],
            "created_at_unix": 1700000000,
            "updated_at_unix": 1700000600,
            "enabled_at_unix": 1700000000,
        }

        calls: list[tuple[str, str, Any, Any]] = []

        def fake_request(
            method: str,
            path: str,
            *,
            body: Any = None,
            query: Any = None,
            expect_empty: bool = False,
            **kwargs: Any,
        ) -> Any:
            calls.append((method, path, query, body))
            if method == "GET" and path == "/alarms":
                return {"alarms": [sample_alarm]}
            if method == "POST" and path == "/alarms":
                return {"alarm": sample_alarm, "warnings": sample_alarm["warnings"]}
            if method == "GET" and path == "/alarms/alm_py_1":
                return {"alarm": sample_alarm}
            if method == "PATCH" and path == "/alarms/alm_py_1":
                updated = dict(sample_alarm, enabled=False, status="disabled")
                return {"alarm": updated, "warnings": []}
            if method == "POST" and path == "/alarms/alm_py_1/mute":
                muted = dict(sample_alarm, is_muted=True, status="muted", muted_until_unix=1700086400)
                return {"alarm": muted}
            if method == "POST" and path == "/alarms/alm_py_1/test":
                return {"results": [{"channel": "email", "status": "sent", "recipients": 3}]}
            if method == "GET" and path == "/alarms/alm_py_1/events":
                return {
                    "events": [
                        {
                            "id": "ev_1",
                            "alarm_id": "alm_py_1",
                            "sandbox_id": "sbx-1",
                            "sandbox_name": "agent-1",
                            "event_type": "resolved",
                            "reason": "matching_activity_observed",
                            "summary": "Egress resumed",
                            "outage_duration_secs": 900,
                            "channels_notified": ["email"],
                            "created_at_unix": 1700002000,
                        }
                    ]
                }
            if method == "DELETE" and path == "/alarms/alm_py_1":
                self.assertTrue(expect_empty)
                return None
            raise AssertionError(f"Unexpected request: {method} {path}")

        with mock.patch.object(self.client, "_request", side_effect=fake_request):
            created = self.client.create_alarm(
                name="Inference Heartbeat",
                description="Watch Anthropic egress",
                target=AlarmTarget.sandbox("sbx-1"),
                condition=AlarmCondition.egress_inactivity(
                    window_secs=86400,
                    domains=["api.anthropic.com"],
                    path_prefix="/v1/messages",
                    require_success=True,
                ),
                when_not_running="fire_on_unexpected_stop",
                channels=AlarmChannels(
                    email=AlarmEmailConfig(enabled=True, recipient_mode="org_owners"),
                    notify_webhooks=True,
                    notify_slack=False,
                ),
            )
            self.assertEqual(created.alarm.id, "alm_py_1")
            self.assertEqual(len(created.warnings), 1)

            listed = self.client.list_alarms(sandbox_id="sbx-1", status="ok")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].instances[0].last_window_requests, 17)

            fetched = self.client.get_alarm("alm_py_1")
            self.assertEqual(fetched.name, "Inference Heartbeat")

            updated = self.client.update_alarm("alm_py_1", enabled=False)
            self.assertEqual(updated.alarm.status, "disabled")

            muted = self.client.mute_alarm("alm_py_1", duration_secs=86400)
            self.assertTrue(muted.is_muted)

            test_results = self.client.test_alarm("alm_py_1")
            self.assertEqual(test_results[0].channel, "email")
            self.assertEqual(test_results[0].recipients, 3)

            events = self.client.list_alarm_events("alm_py_1", limit=25)
            self.assertEqual(events[0].event_type, "resolved")
            self.assertEqual(events[0].outage_duration_secs, 900)

            self.client.delete_alarm("alm_py_1")

        self.assertEqual(calls[0][0:2], ("POST", "/alarms"))
        self.assertEqual(calls[1], ("GET", "/alarms", {"sandbox_id": "sbx-1", "status": "ok"}, None))
        self.assertEqual(calls[4], ("POST", "/alarms/alm_py_1/mute", None, {"duration_secs": 86400}))
        self.assertEqual(calls[6], ("GET", "/alarms/alm_py_1/events", {"limit": 25}, None))
        self.assertEqual(calls[7][0:2], ("DELETE", "/alarms/alm_py_1"))


if __name__ == "__main__":
    unittest.main()
