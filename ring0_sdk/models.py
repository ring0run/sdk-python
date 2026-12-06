"""Typed dataclasses matching the ring0.run Control Plane API (/api/v1) payloads."""

from __future__ import annotations

import base64
import builtins
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True)
class CredentialRule:
    domain: str
    header_name: str
    placeholder: str
    secret_ref: str
    methods: list[str] = field(default_factory=list)
    path_prefix: str = ""
    forward_url: str = ""
    attach_oidc_token: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
            "header_name": self.header_name,
            "placeholder": self.placeholder,
            "secret_ref": self.secret_ref,
            "forward_url": self.forward_url,
            "attach_oidc_token": self.attach_oidc_token,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CredentialRule:
        return cls(
            domain=str(data["domain"]),
            header_name=str(data["header_name"]),
            placeholder=str(data["placeholder"]),
            secret_ref=str(data["secret_ref"]),
            methods=list(data.get("methods") or []),
            path_prefix=str(data.get("path_prefix") or ""),
            forward_url=str(data.get("forward_url") or ""),
            attach_oidc_token=bool(data.get("attach_oidc_token", False)),
        )


@dataclass(slots=True)
class BudgetRule:
    id: str
    domain: str
    max_requests: int
    window_secs: int
    methods: list[str] = field(default_factory=list)
    path_prefix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
            "max_requests": int(self.max_requests),
            "window_secs": int(self.window_secs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BudgetRule:
        return cls(
            id=str(data["id"]),
            domain=str(data["domain"]),
            max_requests=int(data["max_requests"]),
            window_secs=int(data["window_secs"]),
            methods=list(data.get("methods") or []),
            path_prefix=str(data.get("path_prefix") or ""),
        )


@dataclass(slots=True)
class ApprovalRule:
    id: str
    domain: str
    methods: list[str] = field(default_factory=list)
    path_prefix: str = ""
    webhook_url: str = ""
    timeout_secs: int = 300

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
            "webhook_url": self.webhook_url,
            "timeout_secs": int(self.timeout_secs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApprovalRule:
        return cls(
            id=str(data["id"]),
            domain=str(data["domain"]),
            methods=list(data.get("methods") or []),
            path_prefix=str(data.get("path_prefix") or ""),
            webhook_url=str(data.get("webhook_url") or ""),
            timeout_secs=int(data.get("timeout_secs", 300)),
        )


@dataclass(slots=True)
class NetworkPolicy:
    outbound: str = "open"
    inbound: str = "ring0-only"
    allow_domains: list[str] = field(default_factory=list)
    credentials: list[CredentialRule] = field(default_factory=list)
    budgets: list[BudgetRule] = field(default_factory=list)
    approvals: list[ApprovalRule] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outbound": self.outbound,
            "inbound": self.inbound,
            "allow_domains": list(self.allow_domains),
            "credentials": [
                c.to_dict() if isinstance(c, CredentialRule) else dict(c) for c in self.credentials
            ],
            "budgets": [
                b.to_dict() if isinstance(b, BudgetRule) else dict(b) for b in self.budgets
            ],
            "approvals": [
                a.to_dict() if isinstance(a, ApprovalRule) else dict(a) for a in self.approvals
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NetworkPolicy:
        return cls(
            outbound=str(data.get("outbound", "open")),
            inbound=str(data.get("inbound", "ring0-only")),
            allow_domains=list(data.get("allow_domains") or []),
            credentials=[CredentialRule.from_dict(c) for c in (data.get("credentials") or [])],
            budgets=[BudgetRule.from_dict(b) for b in (data.get("budgets") or [])],
            approvals=[ApprovalRule.from_dict(a) for a in (data.get("approvals") or [])],
        )


@dataclass(slots=True)
class HealthStatus:
    status: str
    service: str
    version: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HealthStatus:
        return cls(
            status=str(data.get("status", "")),
            service=str(data.get("service", "")),
            version=str(data.get("version", "")),
        )


@dataclass(slots=True)
class Sandbox:
    id: str
    size: str
    region: str
    state: str
    nested_kvm: bool
    generation: int
    node_id: str
    ssh_command: str
    preview_base_url: str
    idle_hibernate_secs: int
    hard_ttl_secs: int
    last_state_change_unix: int
    created_at: str
    name: str | None = None
    guest_ip: str | None = None
    ttl_action: str = "stop"
    cost_usd: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Sandbox:
        return cls(
            id=str(data["id"]),
            name=data.get("name"),
            size=str(data["size"]),
            region=str(data["region"]),
            state=str(data["state"]),
            nested_kvm=bool(data.get("nested_kvm", False)),
            generation=int(data.get("generation", 1)),
            node_id=str(data.get("node_id", "")),
            guest_ip=data.get("guest_ip"),
            ssh_command=str(data.get("ssh_command", "")),
            preview_base_url=str(data.get("preview_base_url", "")),
            idle_hibernate_secs=int(data.get("idle_hibernate_secs", 0)),
            hard_ttl_secs=int(data.get("hard_ttl_secs", 86400)),
            ttl_action=str(data.get("ttl_action", "stop")),
            cost_usd=float(data.get("cost_usd", 0.0) or 0.0),
            last_state_change_unix=int(data.get("last_state_change_unix", 0)),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class RunStatus:
    run_id: str
    sandbox_id: str
    cmd: str
    cwd: str
    state: str
    exit_code: int | None
    started_at_unix: int
    finished_at_unix: int | None
    duration_ms: int
    total_bytes: int
    retained_from_offset: int
    truncated: bool
    error: str | None
    output_retention_bytes: int
    output_retention_secs: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunStatus:
        return cls(
            run_id=str(data["run_id"]),
            sandbox_id=str(data["sandbox_id"]),
            cmd=str(data.get("cmd", "")),
            cwd=str(data.get("cwd", "")),
            state=str(data.get("state", "")),
            exit_code=int(data["exit_code"]) if data.get("exit_code") is not None else None,
            started_at_unix=int(data.get("started_at_unix", 0)),
            finished_at_unix=(
                int(data["finished_at_unix"])
                if data.get("finished_at_unix") is not None
                else None
            ),
            duration_ms=int(data.get("duration_ms", 0)),
            total_bytes=int(data.get("total_bytes", 0)),
            retained_from_offset=int(data.get("retained_from_offset", 0)),
            truncated=bool(data.get("truncated", False)),
            error=str(data["error"]) if data.get("error") is not None else None,
            output_retention_bytes=int(data.get("output_retention_bytes", 0)),
            output_retention_secs=int(data.get("output_retention_secs", 0)),
        )


@dataclass(slots=True)
class RunOutputChunk:
    offset: int
    end_offset: int
    stream: str
    data: str
    data_base64: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunOutputChunk:
        return cls(
            offset=int(data.get("offset", 0)),
            end_offset=int(data.get("end_offset", 0)),
            stream=str(data.get("stream", "stdout")),
            data=str(data.get("data", "")),
            data_base64=str(data.get("data_base64", "")),
        )


@dataclass(slots=True)
class RunOutputGap:
    from_offset: int
    to_offset: int
    missing_bytes: int
    reason: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunOutputGap:
        return cls(
            from_offset=int(data.get("from_offset", 0)),
            to_offset=int(data.get("to_offset", 0)),
            missing_bytes=int(data.get("missing_bytes", 0)),
            reason=str(data.get("reason", "")),
        )


@dataclass(slots=True)
class RunOutputResult:
    run: RunStatus
    chunks: list[RunOutputChunk]
    requested_offset: int
    next_offset: int
    retained_from_offset: int
    gap: RunOutputGap | None
    done: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunOutputResult:
        gap_raw = data.get("gap")
        return cls(
            run=RunStatus.from_dict(data["run"]),
            chunks=[RunOutputChunk.from_dict(c) for c in (data.get("chunks") or [])],
            requested_offset=int(data.get("requested_offset", 0)),
            next_offset=int(data.get("next_offset", 0)),
            retained_from_offset=int(data.get("retained_from_offset", 0)),
            gap=RunOutputGap.from_dict(gap_raw) if isinstance(gap_raw, Mapping) else None,
            done=bool(data.get("done", False)),
        )


@dataclass(slots=True)
class PreviewTokenResult:
    sandbox_id: str
    port: int
    token: str
    url: str
    expires_at_unix: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreviewTokenResult:
        return cls(
            sandbox_id=str(data["sandbox_id"]),
            port=int(data.get("port", 0)),
            token=str(data.get("token", "")),
            url=str(data.get("url", "")),
            expires_at_unix=int(data.get("expires_at_unix", 0)),
        )


@dataclass(slots=True)
class HibernateResult:
    sandbox: Sandbox
    snapshot_id: str
    snapshot_ms: int
    local_nvme_mib: int
    r2_zstd_mib: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HibernateResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            snapshot_id=str(data.get("snapshot_id", "")),
            snapshot_ms=int(data.get("snapshot_ms", 0)),
            local_nvme_mib=int(data.get("local_nvme_mib", 0)),
            r2_zstd_mib=int(data.get("r2_zstd_mib", 0)),
        )


@dataclass(slots=True)
class WakeResult:
    sandbox: Sandbox
    wake_ms: int
    generation: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WakeResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            wake_ms=int(data.get("wake_ms", 0)),
            generation=int(data.get("generation", 1)),
        )


@dataclass(slots=True)
class StopResult:
    sandbox: Sandbox
    snapshot_id: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StopResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            snapshot_id=str(data.get("snapshot_id", "")),
        )


@dataclass(slots=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool
    # True when the command ran past timeout_secs and was killed. exit_code is then 124 and
    # stdout/stderr hold the output written before the kill.
    timed_out: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecResult:
        return cls(
            exit_code=int(data["exit_code"]),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            duration_ms=int(data.get("duration_ms", 0)),
            truncated=bool(data.get("truncated", False)),
            timed_out=bool(data.get("timed_out", False)),
        )


@dataclass(slots=True)
class ReadFileResult:
    path: str
    mode: int
    size_bytes: int
    content_base64: str
    content_utf8: str | None = None

    def content_bytes(self) -> bytes:
        return base64.b64decode(self.content_base64)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReadFileResult:
        return cls(
            path=str(data["path"]),
            mode=int(data.get("mode", 0)),
            size_bytes=int(data.get("size_bytes", 0)),
            content_base64=str(data.get("content_base64", "")),
            content_utf8=data.get("content_utf8"),
        )


@dataclass(slots=True)
class WriteFileResult:
    path: str
    bytes_written: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WriteFileResult:
        return cls(
            path=str(data["path"]),
            bytes_written=int(data.get("bytes_written", 0)),
        )


@dataclass(slots=True)
class NetworkPolicyResult:
    applied: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NetworkPolicyResult:
        return cls(applied=bool(data.get("applied", False)))


@dataclass(slots=True)
class PendingApproval:
    approval_id: str
    sandbox_id: str
    rule_id: str
    method: str
    domain: str
    path: str
    created_unix: int
    sandbox_name: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingApproval:
        return cls(
            approval_id=str(data["approval_id"]),
            sandbox_id=str(data["sandbox_id"]),
            sandbox_name=data.get("sandbox_name"),
            rule_id=str(data["rule_id"]),
            method=str(data["method"]),
            domain=str(data["domain"]),
            path=str(data["path"]),
            created_unix=int(data.get("created_unix", 0)),
        )


@dataclass(slots=True)
class ResolveApprovalResult:
    resolved: bool
    approval_id: str
    approved: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResolveApprovalResult:
        return cls(
            resolved=bool(data.get("resolved", False)),
            approval_id=str(data.get("approval_id", "")),
            approved=bool(data.get("approved", False)),
        )


@dataclass(slots=True)
class DesktopStartResult:
    sandbox_id: str
    websocket_port: int
    display: str
    viewer_url: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopStartResult:
        return cls(
            sandbox_id=str(data["sandbox_id"]),
            websocket_port=int(data["websocket_port"]),
            display=str(data.get("display", "")),
            viewer_url=str(data.get("viewer_url", "")),
        )


@dataclass(slots=True)
class DesktopStopResult:
    stopped: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopStopResult:
        return cls(stopped=bool(data.get("stopped", False)))


@dataclass(slots=True)
class ScreenshotResult:
    format: str
    duration_ms: int
    bytes: int
    image_base64: str

    # builtins.bytes: the `bytes` field above shadows the builtin inside this class body.
    def image_bytes(self) -> builtins.bytes:
        return base64.b64decode(self.image_base64)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScreenshotResult:
        return cls(
            format=str(data.get("format", "png")),
            duration_ms=int(data.get("duration_ms", 0)),
            bytes=int(data.get("bytes", 0)),
            image_base64=str(data.get("image_base64", "")),
        )


@dataclass(slots=True)
class DesktopInputResult:
    duration_ms: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopInputResult:
        return cls(duration_ms=int(data.get("duration_ms", 0)))


@dataclass(slots=True)
class Snapshot:
    snapshot_id: str
    sandbox_id: str
    label: str
    delta_mib: int
    uploaded_to_r2: bool
    created_at: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Snapshot:
        return cls(
            snapshot_id=str(data["snapshot_id"]),
            sandbox_id=str(data["sandbox_id"]),
            label=str(data.get("label", "")),
            delta_mib=int(data.get("delta_mib", 0)),
            uploaded_to_r2=bool(data.get("uploaded_to_r2", False)),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class Schedule:
    id: str
    sandbox_id: str
    interval_secs: int
    cmd: str
    rehibernate_after: bool
    enabled: bool
    created_at: str
    next_run_unix: int
    run_count: int
    last_run_unix: int | None = None
    last_exit_code: int | None = None
    last_output: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Schedule:
        return cls(
            id=str(data["id"]),
            sandbox_id=str(data["sandbox_id"]),
            interval_secs=int(data["interval_secs"]),
            cmd=str(data["cmd"]),
            rehibernate_after=bool(data.get("rehibernate_after", True)),
            enabled=bool(data.get("enabled", True)),
            created_at=str(data.get("created_at", "")),
            last_run_unix=data.get("last_run_unix"),
            next_run_unix=int(data.get("next_run_unix", 0)),
            last_exit_code=data.get("last_exit_code"),
            last_output=data.get("last_output"),
            run_count=int(data.get("run_count", 0)),
        )


@dataclass(slots=True)
class SandboxUsage:
    sandbox_id: str
    name: str | None
    size: str
    state: str
    running_secs: int
    cost_usd: float
    rate_usd_per_hr: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxUsage:
        return cls(
            sandbox_id=str(data["sandbox_id"]),
            name=data.get("name"),
            size=str(data["size"]),
            state=str(data["state"]),
            running_secs=int(data.get("running_secs", 0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            rate_usd_per_hr=float(data.get("rate_usd_per_hr", 0.0)),
        )


@dataclass(slots=True)
class LedgerEntry:
    timestamp_unix: int
    sandbox_id: str
    size: str
    running_secs: int
    cost_usd: float
    reason: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LedgerEntry:
        return cls(
            timestamp_unix=int(data.get("timestamp_unix", 0)),
            sandbox_id=str(data["sandbox_id"]),
            size=str(data["size"]),
            running_secs=int(data.get("running_secs", 0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            reason=str(data.get("reason", "")),
        )


@dataclass(slots=True)
class BalanceSummary:
    starting_credits_usd: float
    spent_usd: float
    settled_spent_usd: float
    accrued_unsettled_usd: float
    remaining_credits_usd: float
    running_sandboxes: int
    hibernated_sandboxes: int
    stopped_sandboxes: int
    current_burn_rate_usd_per_hr: float
    total_running_secs: int
    per_sandbox: list[SandboxUsage] = field(default_factory=list)
    recent_entries: list[LedgerEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BalanceSummary:
        return cls(
            starting_credits_usd=float(data.get("starting_credits_usd", 0.0)),
            spent_usd=float(data.get("spent_usd", 0.0)),
            settled_spent_usd=float(data.get("settled_spent_usd", 0.0)),
            accrued_unsettled_usd=float(data.get("accrued_unsettled_usd", 0.0)),
            remaining_credits_usd=float(data.get("remaining_credits_usd", 0.0)),
            running_sandboxes=int(data.get("running_sandboxes", 0)),
            hibernated_sandboxes=int(data.get("hibernated_sandboxes", 0)),
            stopped_sandboxes=int(data.get("stopped_sandboxes", 0)),
            current_burn_rate_usd_per_hr=float(data.get("current_burn_rate_usd_per_hr", 0.0)),
            total_running_secs=int(data.get("total_running_secs", 0)),
            per_sandbox=[SandboxUsage.from_dict(x) for x in (data.get("per_sandbox") or [])],
            recent_entries=[LedgerEntry.from_dict(x) for x in (data.get("recent_entries") or [])],
        )


@dataclass(slots=True)
class NodeInfo:
    node_id: str
    region: str
    total_threads: int
    allocated_vcpus: int
    total_ram_mib: int
    allocated_ram_mib: int
    zfs_free_gib: int
    running_sandboxes: int
    hibernated_sandboxes: int
    grpc_endpoint: str
    warm_pool_ready: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NodeInfo:
        return cls(
            node_id=str(data["node_id"]),
            region=str(data.get("region", "")),
            total_threads=int(data.get("total_threads", 0)),
            allocated_vcpus=int(data.get("allocated_vcpus", 0)),
            total_ram_mib=int(data.get("total_ram_mib", 0)),
            allocated_ram_mib=int(data.get("allocated_ram_mib", 0)),
            zfs_free_gib=int(data.get("zfs_free_gib", 0)),
            running_sandboxes=int(data.get("running_sandboxes", 0)),
            hibernated_sandboxes=int(data.get("hibernated_sandboxes", 0)),
            grpc_endpoint=str(data.get("grpc_endpoint", "")),
            warm_pool_ready=int(data.get("warm_pool_ready", 0)),
        )


@dataclass(slots=True)
class SecretView:
    id: str
    name: str
    description: str
    allowed_domains: list[str]
    value_preview: str
    version: int
    created_at: str
    updated_at: str
    last_used_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecretView:
        return cls(
            id=str(data.get("id", "")),
            name=str(data["name"]),
            description=str(data.get("description") or ""),
            allowed_domains=list(data.get("allowed_domains") or []),
            value_preview=str(data.get("value_preview", "****")),
            version=int(data.get("version", 1)),
            last_used_at=data.get("last_used_at"),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(slots=True)
class EnvironmentView:
    name: str
    repos: list[str]
    env_vars: dict[str, str]
    secret_files: list[dict[str, Any]]
    setup_script: str
    safe_for_third_parties: bool
    created_at: str
    updated_at: str
    network_policy: NetworkPolicy | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EnvironmentView:
        raw_pol = data.get("network_policy")
        pol = NetworkPolicy.from_dict(raw_pol) if isinstance(raw_pol, Mapping) else None
        return cls(
            name=str(data["name"]),
            repos=list(data.get("repos") or []),
            env_vars={str(k): str(v) for k, v in (data.get("env_vars") or {}).items()},
            secret_files=[dict(x) for x in (data.get("secret_files") or [])],
            setup_script=str(data.get("setup_script") or ""),
            safe_for_third_parties=bool(data.get("safe_for_third_parties", False)),
            network_policy=pol,
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(slots=True)
class SshKeyView:
    id: str
    name: str
    key_type: str
    fingerprint: str
    public_key_preview: str
    created_at: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SshKeyView:
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            key_type=str(data.get("key_type", "")),
            fingerprint=str(data.get("fingerprint", "")),
            public_key_preview=str(data.get("public_key_preview", "")),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class WebhookTestResult:
    webhook_id: str
    delivered: bool
    latency_ms: int
    http_status: int | None = None
    error: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebhookTestResult:
        raw_status = data.get("http_status")
        return cls(
            webhook_id=str(data.get("webhook_id", "")),
            delivered=bool(data.get("delivered", False)),
            http_status=int(raw_status) if raw_status is not None else None,
            latency_ms=int(data.get("latency_ms", 0)),
            error=data.get("error"),
        )


@dataclass(slots=True)
class AuditLogRecord:
    id: str
    org_id: str
    action: str
    resource_type: str
    resource_id: str
    actor: str
    summary: str
    created_at: str
    sandbox_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditLogRecord:
        raw_meta = data.get("metadata")
        meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            sandbox_id=data.get("sandbox_id"),
            action=str(data["action"]),
            resource_type=str(data.get("resource_type", "")),
            resource_id=str(data.get("resource_id", "")),
            actor=str(data.get("actor", "")),
            summary=str(data.get("summary", "")),
            metadata=meta,
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class ConsoleBillingSummary:
    credits_remaining_usd: float
    current_burn_rate_usd_per_hr: float
    free_tier_weekly_used_secs: int = 0
    # None on paid plans, which have no weekly free-tier cap.
    free_tier_weekly_limit_secs: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConsoleBillingSummary:
        rem = data.get("credits_remaining_usd", data.get("remaining_credits_usd", 0.0))
        raw_limit = data.get("free_tier_weekly_limit_secs")
        return cls(
            credits_remaining_usd=float(rem),
            current_burn_rate_usd_per_hr=float(data.get("current_burn_rate_usd_per_hr", 0.0)),
            free_tier_weekly_used_secs=int(data.get("free_tier_weekly_used_secs") or 0),
            free_tier_weekly_limit_secs=int(raw_limit) if raw_limit is not None else None,
        )


@dataclass(slots=True)
class ConsoleOverview:
    org: dict[str, Any]
    counts: dict[str, Any]
    billing: ConsoleBillingSummary
    recent_audit_logs: list[AuditLogRecord] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConsoleOverview:
        return cls(
            org=dict(data.get("org") or {}),
            counts=dict(data.get("counts") or {}),
            billing=ConsoleBillingSummary.from_dict(data.get("billing") or {}),
            recent_audit_logs=[
                AuditLogRecord.from_dict(item) for item in (data.get("recent_audit_logs") or [])
            ],
        )
