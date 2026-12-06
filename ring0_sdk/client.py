"""Zero-dependency stdlib urllib client for the ring0.run Control Plane API (/api/v1)."""

from __future__ import annotations

import base64
import http.client
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Literal, Mapping, overload

from .models import (
    AuditLogRecord,
    BalanceSummary,
    ConsoleOverview,
    DesktopInputResult,
    DesktopStartResult,
    DesktopStopResult,
    EnvironmentView,
    ExecResult,
    HealthStatus,
    HibernateResult,
    NetworkPolicy,
    NetworkPolicyResult,
    NodeInfo,
    PendingApproval,
    PreviewTokenResult,
    ReadFileResult,
    ResolveApprovalResult,
    RunOutputResult,
    RunStatus,
    Sandbox,
    Schedule,
    ScreenshotResult,
    SecretView,
    Snapshot,
    SshKeyView,
    StopResult,
    WakeResult,
    WebhookTestResult,
    WriteFileResult,
)

DEFAULT_API_URL = "https://api.ring0.run"
DEFAULT_EDGE_URL = "https://on.ring0.run"


class Ring0Error(Exception):
    """Structured error raised when the ring0.run API returns a non-2xx HTTP status or network fails."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 0,
        code: str = "unknown_error",
        body: Any = None,
        method: str | None = None,
        path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body
        self.method = method
        self.path = path


def _normalize_api_base(url: str) -> str:
    clean = (url or DEFAULT_API_URL).strip().rstrip("/")
    if clean.endswith("/api/v1"):
        clean = clean[: -len("/api/v1")]
    return clean


def _normalize_edge_base(url: str) -> str:
    return (url or DEFAULT_EDGE_URL).strip().rstrip("/")


def _quote(segment: str) -> str:
    return urllib.parse.quote(segment, safe="")


def _policy_to_dict(policy: NetworkPolicy | Mapping[str, Any] | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    if isinstance(policy, NetworkPolicy):
        return policy.to_dict()
    return dict(policy)


class Ring0Client:
    """Synchronous zero-dependency Python 3.10+ client for the ring0.run Control Plane API (`/api/v1`)."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        edge_url: str | None = None,
        api_key: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.api_url = _normalize_api_base(api_url or os.environ.get("RING0_API_URL", DEFAULT_API_URL))
        self.edge_url = _normalize_edge_base(edge_url or os.environ.get("RING0_EDGE_URL", DEFAULT_EDGE_URL))
        self.api_key = api_key if api_key is not None else os.environ.get("RING0_API_KEY", "")
        self.timeout = timeout

    def preview_url(self, sandbox_id: str, port: int, subpath: str = "") -> str:
        """Build the Wake-on-HTTP/WebSocket preview URL for a sandbox port."""
        if not sandbox_id:
            raise Ring0Error("sandbox_id is required", code="invalid_argument")
        if not isinstance(port, int) or port < 1 or port > 65535:
            raise Ring0Error(f"invalid port: {port}", code="invalid_argument")
        suffix = ""
        if subpath:
            suffix = subpath if subpath.startswith("/") else f"/{subpath}"
        return f"{self.edge_url}/s/{_quote(sandbox_id)}/{port}{suffix}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        query: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        auth: bool = True,
        raw_bytes: bool = False,
        expect_empty: bool = False,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.api_url}/api/v1{path}"
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"

        req_headers: dict[str, str] = {"User-Agent": "ring0-sdk-python/0.3.0"}  # x-release-please-version
        if headers:
            req_headers.update(headers)
        if auth and self.api_key:
            req_headers["Authorization"] = f"Bearer {self.api_key}"

        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        eff_timeout = self.timeout if timeout is None else timeout

        try:
            with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
                status = resp.status
                payload = resp.read()
        except urllib.error.HTTPError as exc:
            with exc:
                raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            parsed: Any = None
            try:
                parsed = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed = None
            code = (
                str(parsed["error"])
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str)
                else f"http_{exc.code}"
            )
            msg = (
                str(parsed["message"])
                if isinstance(parsed, dict) and isinstance(parsed.get("message"), str)
                else (raw_err or exc.reason or f"HTTP {exc.code}")
            )
            raise Ring0Error(
                f"ring0 API error ({exc.code} {code}): {msg}",
                status=exc.code,
                code=code,
                body=parsed if parsed is not None else raw_err,
                method=method,
                path=path,
            ) from exc
        except urllib.error.URLError as exc:
            raise Ring0Error(
                f"Network request failed ({method} {path}): {exc.reason}",
                status=0,
                code="timeout" if isinstance(exc.reason, TimeoutError) else "network_error",
                method=method,
                path=path,
            ) from exc
        except TimeoutError as exc:
            # Read timeouts surface from getresponse()/read() unwrapped by urllib.
            raise Ring0Error(
                f"Request timed out after {eff_timeout}s ({method} {path})",
                status=0,
                code="timeout",
                method=method,
                path=path,
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            # Dropped connections (RemoteDisconnected, ConnectionResetError, IncompleteRead).
            raise Ring0Error(
                f"Network request failed ({method} {path}): {exc!r}",
                status=0,
                code="network_error",
                method=method,
                path=path,
            ) from exc

        if expect_empty or status == 204:
            return None
        if raw_bytes:
            return payload
        if not payload:
            return None
        try:
            return json.loads(payload.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise Ring0Error(
                f"Failed to decode JSON response for {method} {path}",
                status=status,
                code="invalid_json",
                body=payload.decode("utf-8", errors="replace"),
                method=method,
                path=path,
            ) from exc

    # ------------------------------------------------------------------
    # Health & Infrastructure
    # ------------------------------------------------------------------

    def health(self) -> HealthStatus:
        """GET /api/v1/health (unauthenticated)."""
        data = self._request("GET", "/health", auth=False)
        return HealthStatus.from_dict(data)

    def get_console_overview(self) -> ConsoleOverview:
        """GET /api/v1/console/overview."""
        data = self._request("GET", "/console/overview")
        return ConsoleOverview.from_dict(data)

    def get_balance(self) -> BalanceSummary:
        """GET /api/v1/billing/balance."""
        data = self._request("GET", "/billing/balance")
        return BalanceSummary.from_dict(data)

    def list_nodes(self) -> list[NodeInfo]:
        """GET /api/v1/nodes."""
        data = self._request("GET", "/nodes")
        return [NodeInfo.from_dict(item) for item in data]

    # ------------------------------------------------------------------
    # Sandbox Lifecycle
    # ------------------------------------------------------------------

    def create_sandbox(
        self,
        *,
        name: str | None = None,
        size: str | None = None,
        region: str | None = None,
        nested_kvm: bool | None = None,
        from_snapshot: str | None = None,
        environment: str | None = None,
        third_party: bool | None = None,
        idle_hibernate_secs: int | None = None,
        hard_ttl_secs: int | None = None,
        ttl_action: str | None = None,
        env_vars: Mapping[str, str] | None = None,
        setup_script: str | None = None,
        ssh_authorized_keys: list[str] | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Sandbox:
        """POST /api/v1/sandboxes."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if size is not None:
            payload["size"] = size
        if region is not None:
            payload["region"] = region
        if nested_kvm is not None:
            payload["nested_kvm"] = nested_kvm
        if from_snapshot is not None:
            payload["from_snapshot"] = from_snapshot
        if environment is not None:
            payload["environment"] = environment
        if third_party is not None:
            payload["third_party"] = third_party
        if idle_hibernate_secs is not None:
            payload["idle_hibernate_secs"] = idle_hibernate_secs
        if hard_ttl_secs is not None:
            payload["hard_ttl_secs"] = hard_ttl_secs
        if ttl_action is not None:
            payload["ttl_action"] = ttl_action
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if ssh_authorized_keys is not None:
            payload["ssh_authorized_keys"] = list(ssh_authorized_keys)
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request("POST", "/sandboxes", body=payload, headers=headers)
        return Sandbox.from_dict(data)

    def list_sandboxes(self) -> list[Sandbox]:
        """GET /api/v1/sandboxes."""
        data = self._request("GET", "/sandboxes")
        return [Sandbox.from_dict(item) for item in data]

    def get_sandbox(self, sandbox_id: str) -> Sandbox:
        """GET /api/v1/sandboxes/{id}."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}")
        return Sandbox.from_dict(data)

    def update_sandbox(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        idle_hibernate_secs: int | None = None,
        hard_ttl_secs: int | None = None,
        ttl_action: str | None = None,
    ) -> Sandbox:
        """PATCH /api/v1/sandboxes/{id}."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if idle_hibernate_secs is not None:
            payload["idle_hibernate_secs"] = idle_hibernate_secs
        if hard_ttl_secs is not None:
            payload["hard_ttl_secs"] = hard_ttl_secs
        if ttl_action is not None:
            payload["ttl_action"] = ttl_action
        data = self._request("PATCH", f"/sandboxes/{_quote(sandbox_id)}", body=payload)
        return Sandbox.from_dict(data)

    def destroy_sandbox(self, sandbox_id: str) -> None:
        """DELETE /api/v1/sandboxes/{id} (204 No Content)."""
        self._request("DELETE", f"/sandboxes/{_quote(sandbox_id)}", expect_empty=True)

    def hibernate_sandbox(
        self,
        sandbox_id: str,
        *,
        archive: bool | None = None,
        upload_to_r2: bool | None = None,
    ) -> HibernateResult:
        """POST /api/v1/sandboxes/{id}/hibernate."""
        offload = archive if archive is not None else upload_to_r2
        body = {"upload_to_r2": offload} if offload is not None else None
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/hibernate", body=body)
        return HibernateResult.from_dict(data)

    def wake_sandbox(self, sandbox_id: str, *, reason: str | None = None) -> WakeResult:
        """POST /api/v1/sandboxes/{id}/wake."""
        body = {"reason": reason} if reason is not None else None
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/wake", body=body)
        return WakeResult.from_dict(data)

    def fork_sandbox(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        mode: str | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Sandbox:
        """POST /api/v1/sandboxes/{id}/fork."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if mode is not None:
            payload["mode"] = mode
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        body = payload if payload else None
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request(
            "POST", f"/sandboxes/{_quote(sandbox_id)}/fork", body=body, headers=headers
        )
        return Sandbox.from_dict(data)

    def create_preview_token(
        self,
        sandbox_id: str,
        *,
        port: int = 8080,
        ttl_secs: int = 3600,
    ) -> PreviewTokenResult:
        """POST /api/v1/sandboxes/{id}/preview-token."""
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/preview-token",
            body={"port": port, "ttl_secs": ttl_secs},
        )
        return PreviewTokenResult.from_dict(data)

    def stop_sandbox(self, sandbox_id: str, *, take_final_snapshot: bool | None = None) -> StopResult:
        """POST /api/v1/sandboxes/{id}/stop."""
        body = {"take_final_snapshot": take_final_snapshot} if take_final_snapshot is not None else None
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/stop", body=body)
        return StopResult.from_dict(data)

    # ------------------------------------------------------------------
    # Execution & Filesystem
    # ------------------------------------------------------------------

    def exec(
        self,
        sandbox_id: str,
        cmd: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_secs: int | None = None,
        stdin: str | None = None,
        max_output_bytes: int | None = None,
        idempotency_key: str | None = None,
    ) -> ExecResult:
        """POST /api/v1/sandboxes/{id}/commands."""
        payload: dict[str, Any] = {"cmd": cmd}
        if cwd is not None:
            payload["cwd"] = cwd
        if env is not None:
            payload["env"] = dict(env)
        if timeout_secs is not None:
            payload["timeout_secs"] = timeout_secs
        if stdin is not None:
            payload["stdin"] = stdin
        if max_output_bytes is not None:
            payload["max_output_bytes"] = max_output_bytes
        # The server applies a 60s command timeout when timeout_secs is omitted or 0; leave
        # headroom so its response arrives before the client gives up.
        req_timeout = max(self.timeout, float((timeout_secs or 60) + 15))
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/commands",
            body=payload,
            headers=headers,
            timeout=req_timeout,
        )
        return ExecResult.from_dict(data)

    def start_run(
        self,
        sandbox_id: str,
        cmd: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_secs: int | None = None,
        max_output_bytes: int | None = None,
        idempotency_key: str | None = None,
    ) -> RunStatus:
        """POST /api/v1/sandboxes/{id}/runs."""
        payload: dict[str, Any] = {"cmd": cmd}
        if cwd is not None:
            payload["cwd"] = cwd
        if env is not None:
            payload["env"] = dict(env)
        if timeout_secs is not None:
            payload["timeout_secs"] = timeout_secs
        if max_output_bytes is not None:
            payload["max_output_bytes"] = max_output_bytes
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/runs",
            body=payload,
            headers=headers,
        )
        return RunStatus.from_dict(data)

    def list_runs(self, sandbox_id: str) -> list[RunStatus]:
        """GET /api/v1/sandboxes/{id}/runs."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}/runs")
        return [RunStatus.from_dict(item) for item in data]

    def get_run(self, sandbox_id: str, run_id: str) -> RunStatus:
        """GET /api/v1/sandboxes/{id}/runs/{run_id}."""
        data = self._request(
            "GET", f"/sandboxes/{_quote(sandbox_id)}/runs/{_quote(run_id)}"
        )
        return RunStatus.from_dict(data)

    def read_run_output(
        self,
        sandbox_id: str,
        run_id: str,
        *,
        offset: int = 0,
        limit: int | None = None,
        wait_ms: int | None = None,
    ) -> RunOutputResult:
        """GET /api/v1/sandboxes/{id}/runs/{run_id}/output."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/runs/{_quote(run_id)}/output",
            query={"offset": offset, "limit": limit, "wait_ms": wait_ms},
        )
        return RunOutputResult.from_dict(data)

    def cancel_run(self, sandbox_id: str, run_id: str) -> RunStatus:
        """POST /api/v1/sandboxes/{id}/runs/{run_id}/cancel."""
        data = self._request(
            "POST", f"/sandboxes/{_quote(sandbox_id)}/runs/{_quote(run_id)}/cancel", body={}
        )
        return RunStatus.from_dict(data)

    @overload
    def read_file(
        self, sandbox_id: str, path: str, *, max_bytes: int | None = None, raw: Literal[False] = False
    ) -> ReadFileResult: ...

    @overload
    def read_file(
        self, sandbox_id: str, path: str, *, max_bytes: int | None = None, raw: Literal[True]
    ) -> bytes: ...

    def read_file(
        self,
        sandbox_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
        raw: bool = False,
    ) -> ReadFileResult | bytes:
        """GET /api/v1/sandboxes/{id}/files?path=..."""
        headers = {"Accept": "application/octet-stream"} if raw else None
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/files",
            query={"path": path, "max_bytes": max_bytes},
            headers=headers,
            raw_bytes=raw,
        )
        if raw:
            return bytes(data)
        return ReadFileResult.from_dict(data)

    def write_file(
        self,
        sandbox_id: str,
        path: str,
        content: str | bytes | None = None,
        *,
        content_base64: str | None = None,
        mode: int | None = None,
    ) -> WriteFileResult:
        """PUT /api/v1/sandboxes/{id}/files."""
        payload: dict[str, Any] = {"path": path}
        if isinstance(content, (bytes, bytearray)):
            payload["content_base64"] = base64.b64encode(bytes(content)).decode("ascii")
        elif content is not None:
            payload["content"] = content
        elif content_base64 is not None:
            payload["content_base64"] = content_base64
        if mode is not None:
            payload["mode"] = mode
        data = self._request("PUT", f"/sandboxes/{_quote(sandbox_id)}/files", body=payload)
        return WriteFileResult.from_dict(data)

    # ------------------------------------------------------------------
    # Safe YOLO Network Policy & Approvals
    # ------------------------------------------------------------------

    def update_network_policy(
        self,
        sandbox_id: str,
        policy: NetworkPolicy | Mapping[str, Any],
    ) -> NetworkPolicyResult:
        """PUT /api/v1/sandboxes/{id}/network-policy."""
        data = self._request(
            "PUT",
            f"/sandboxes/{_quote(sandbox_id)}/network-policy",
            body=_policy_to_dict(policy),
        )
        return NetworkPolicyResult.from_dict(data)

    def list_all_approvals(self) -> list[PendingApproval]:
        """GET /api/v1/approvals (org-wide pending approvals)."""
        data = self._request("GET", "/approvals")
        items = data.get("approvals", []) if isinstance(data, Mapping) else data
        return [PendingApproval.from_dict(item) for item in items]

    def list_approvals(self, sandbox_id: str) -> list[PendingApproval]:
        """GET /api/v1/sandboxes/{id}/approvals."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}/approvals")
        return [PendingApproval.from_dict(item) for item in data]

    def resolve_approval(
        self,
        sandbox_id: str,
        approval_id: str,
        *,
        approved: bool,
        reason: str = "",
    ) -> ResolveApprovalResult:
        """POST /api/v1/sandboxes/{id}/approvals/{approval_id}."""
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/approvals/{_quote(approval_id)}",
            body={"approved": bool(approved), "reason": reason},
        )
        return ResolveApprovalResult.from_dict(data)

    # ------------------------------------------------------------------
    # On-Demand Virtual Desktop & Computer Use
    # ------------------------------------------------------------------

    def start_desktop(
        self,
        sandbox_id: str,
        *,
        width: int | None = None,
        height: int | None = None,
        fps: int | None = None,
    ) -> DesktopStartResult:
        """POST /api/v1/sandboxes/{id}/desktop."""
        payload: dict[str, Any] = {}
        if width is not None:
            payload["width"] = width
        if height is not None:
            payload["height"] = height
        if fps is not None:
            payload["fps"] = fps
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/desktop",
            body=payload if payload else None,
        )
        return DesktopStartResult.from_dict(data)

    def stop_desktop(self, sandbox_id: str) -> DesktopStopResult:
        """DELETE /api/v1/sandboxes/{id}/desktop."""
        data = self._request("DELETE", f"/sandboxes/{_quote(sandbox_id)}/desktop")
        return DesktopStopResult.from_dict(data)

    @overload
    def desktop_screenshot(
        self, sandbox_id: str, *, format: str = "png", raw: Literal[False] = False
    ) -> ScreenshotResult: ...

    @overload
    def desktop_screenshot(
        self, sandbox_id: str, *, format: str = "png", raw: Literal[True]
    ) -> bytes: ...

    def desktop_screenshot(
        self,
        sandbox_id: str,
        *,
        format: str = "png",
        raw: bool = False,
    ) -> ScreenshotResult | bytes:
        """POST /api/v1/sandboxes/{id}/desktop/screenshot."""
        accept = "image/webp" if format.lower() == "webp" else "image/png"
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/screenshot",
            body={"format": format, "raw": bool(raw)},
            headers={"Accept": accept} if raw else None,
            raw_bytes=raw,
        )
        if raw:
            return bytes(data)
        return ScreenshotResult.from_dict(data)

    def desktop_input(
        self,
        sandbox_id: str,
        action: str | Mapping[str, Any],
        **kwargs: Any,
    ) -> DesktopInputResult:
        """POST /api/v1/sandboxes/{id}/desktop/input."""
        if isinstance(action, Mapping):
            payload = dict(action)
        else:
            payload = {"action": action, **kwargs}
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/input",
            body=payload,
        )
        return DesktopInputResult.from_dict(data)

    # ------------------------------------------------------------------
    # Snapshots & Wake-on-Cron Schedules
    # ------------------------------------------------------------------

    def create_snapshot(
        self,
        sandbox_id: str,
        *,
        label: str | None = None,
        archive: bool | None = None,
        upload_to_r2: bool | None = None,
    ) -> Snapshot:
        """POST /api/v1/sandboxes/{id}/snapshots."""
        payload: dict[str, Any] = {}
        if label is not None:
            payload["label"] = label
        offload = archive if archive is not None else upload_to_r2
        if offload is not None:
            payload["upload_to_r2"] = offload
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/snapshots",
            body=payload if payload else None,
        )
        return Snapshot.from_dict(data)

    def list_snapshots(self) -> list[Snapshot]:
        """GET /api/v1/snapshots."""
        data = self._request("GET", "/snapshots")
        return [Snapshot.from_dict(item) for item in data]

    def delete_snapshot(self, snapshot_id: str) -> None:
        """DELETE /api/v1/snapshots/{snapshot_id} (204 No Content)."""
        self._request("DELETE", f"/snapshots/{_quote(snapshot_id)}", expect_empty=True)

    def create_schedule(
        self,
        sandbox_id: str,
        *,
        interval_secs: int,
        cmd: str,
        rehibernate_after: bool = True,
    ) -> Schedule:
        """POST /api/v1/sandboxes/{id}/schedules."""
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/schedules",
            body={
                "interval_secs": int(interval_secs),
                "cmd": cmd,
                "rehibernate_after": bool(rehibernate_after),
            },
        )
        return Schedule.from_dict(data)

    def list_schedules(self, sandbox_id: str) -> list[Schedule]:
        """GET /api/v1/sandboxes/{id}/schedules."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}/schedules")
        return [Schedule.from_dict(item) for item in data]

    def delete_schedule(self, sandbox_id: str, schedule_id: str) -> None:
        """DELETE /api/v1/sandboxes/{id}/schedules/{schedule_id} (204 No Content)."""
        self._request(
            "DELETE",
            f"/sandboxes/{_quote(sandbox_id)}/schedules/{_quote(schedule_id)}",
            expect_empty=True,
        )

    # ------------------------------------------------------------------
    # Encrypted Organization Secrets Vault
    # ------------------------------------------------------------------

    def list_secrets(self) -> list[SecretView]:
        """GET /api/v1/secrets."""
        data = self._request("GET", "/secrets")
        items = data.get("secrets", []) if isinstance(data, Mapping) else data
        return [SecretView.from_dict(item) for item in items]

    def create_secret(
        self,
        name: str,
        value: str,
        *,
        description: str | None = None,
        allowed_domains: list[str] | None = None,
    ) -> SecretView:
        """POST /api/v1/secrets."""
        payload: dict[str, Any] = {"name": name, "value": value}
        if description is not None:
            payload["description"] = description
        if allowed_domains is not None:
            payload["allowed_domains"] = list(allowed_domains)
        data = self._request("POST", "/secrets", body=payload)
        return SecretView.from_dict(data)

    def get_secret(self, name: str) -> SecretView:
        """GET /api/v1/secrets/{name}."""
        data = self._request("GET", f"/secrets/{_quote(name)}")
        return SecretView.from_dict(data)

    def rotate_secret(
        self,
        name: str,
        *,
        value: str | None = None,
        description: str | None = None,
        allowed_domains: list[str] | None = None,
    ) -> SecretView:
        """PUT /api/v1/secrets/{name}."""
        payload: dict[str, Any] = {}
        if value is not None:
            payload["value"] = value
        if description is not None:
            payload["description"] = description
        if allowed_domains is not None:
            payload["allowed_domains"] = list(allowed_domains)
        data = self._request("PUT", f"/secrets/{_quote(name)}", body=payload)
        return SecretView.from_dict(data)

    def delete_secret(self, name: str) -> None:
        """DELETE /api/v1/secrets/{name} (204 No Content)."""
        self._request("DELETE", f"/secrets/{_quote(name)}", expect_empty=True)

    # ------------------------------------------------------------------
    # Reusable Environments, SSH Keys, Webhooks & Audit Logs
    # ------------------------------------------------------------------

    def upsert_environment(
        self,
        name: str,
        *,
        repos: list[str] | None = None,
        env_vars: Mapping[str, str] | None = None,
        secret_files: list[Mapping[str, Any]] | None = None,
        setup_script: str | None = None,
        safe_for_third_parties: bool | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
    ) -> EnvironmentView:
        """PUT /api/v1/environments/{name}."""
        payload: dict[str, Any] = {"name": name}
        if repos is not None:
            payload["repos"] = list(repos)
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if secret_files is not None:
            payload["secret_files"] = [dict(f) for f in secret_files]
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if safe_for_third_parties is not None:
            payload["safe_for_third_parties"] = safe_for_third_parties
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        data = self._request("PUT", f"/environments/{_quote(name)}", body=payload)
        return EnvironmentView.from_dict(data)

    def list_ssh_keys(self) -> list[SshKeyView]:
        """GET /api/v1/ssh-keys."""
        data = self._request("GET", "/ssh-keys")
        items = data.get("ssh_keys", []) if isinstance(data, Mapping) else data
        return [SshKeyView.from_dict(item) for item in items]

    def add_ssh_key(self, name: str, public_key: str) -> SshKeyView:
        """POST /api/v1/ssh-keys."""
        data = self._request("POST", "/ssh-keys", body={"name": name, "public_key": public_key})
        return SshKeyView.from_dict(data)

    def delete_ssh_key(self, key_id: str) -> None:
        """DELETE /api/v1/ssh-keys/{id} (204 No Content)."""
        self._request("DELETE", f"/ssh-keys/{_quote(key_id)}", expect_empty=True)

    def test_webhook(self, webhook_id: str) -> WebhookTestResult:
        """POST /api/v1/webhooks/{id}/test."""
        data = self._request("POST", f"/webhooks/{_quote(webhook_id)}/test")
        return WebhookTestResult.from_dict(data)

    def list_audit_logs(
        self,
        *,
        limit: int | None = None,
        sandbox_id: str | None = None,
        action: str | None = None,
    ) -> list[AuditLogRecord]:
        """GET /api/v1/audit-logs."""
        data = self._request(
            "GET",
            "/audit-logs",
            query={"limit": limit, "sandbox_id": sandbox_id, "action": action},
        )
        items = data.get("audit_logs", []) if isinstance(data, Mapping) else data
        return [AuditLogRecord.from_dict(item) for item in items]
