"""Zero-dependency stdlib urllib client for the ring0.run Control Plane API (/api/v1)."""

from __future__ import annotations

import base64
import datetime
import email.utils
import http.client
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Literal, Mapping, overload

from .models import (
    ApiKeyView,
    AuditLogRecord,
    AuthorityFactExtractor,
    AuthorityFixtureGrant,
    AuthorityGrantView,
    AuthorityPinnedProcedure,
    AuthoritySourceView,
    BalanceSummary,
    BillingPlansResult,
    BillingSessionUrlResult,
    BrowserStartResult,
    BudgetRule,
    CancelRaceResult,
    ConsoleOverview,
    CreateCheckpointResult,
    DebugArtifact,
    DebugForkResult,
    DesktopInputResult,
    DesktopRecordResult,
    DesktopStartResult,
    DesktopStopResult,
    DisconnectVlanTailscaleResult,
    DlpStatus,
    DsseEnvelope,
    EgressCassetteDetail,
    EgressCassetteSummary,
    EgressDlpPolicy,
    EnvironmentView,
    EvalRunRecord,
    EvalTaskInput,
    ExecResult,
    FlushVcrResult,
    FreezeDebugResult,
    GetAuthorityGrantResult,
    GetAuthoritySourceResult,
    GetProcedureResult,
    GetTemplateResult,
    HealthStatus,
    HibernateResult,
    ListCheckpointsResult,
    ListTemplatesResult,
    MintAuthorityEventResult,
    NetworkPolicy,
    NetworkPolicyObservationResult,
    NetworkPolicyResult,
    NodeInfo,
    OAuthGrantView,
    OfficialTemplateView,
    OrgSummaryView,
    PendingApproval,
    PreviewTokenResult,
    ProcedureAuthorityConfig,
    ProcedureCapability,
    ProcedureFixture,
    ProcedureInvocationRecord,
    ProcedurePolicy,
    ProcedureRecord,
    ProcedureRevisionResult,
    ProcedureSingleSimResult,
    PromoteRaceResult,
    RaceDiffsResult,
    RaceView,
    ReadFileResult,
    ReceiptJwks,
    ReconcileAuthorityGrantResult,
    ResetDoomLoopResult,
    ResizeResult,
    ResolveApprovalResult,
    RevokeAuthorityGrantResult,
    RevokeOAuthGrantResult,
    RewindResult,
    RunOutputResult,
    RunStatus,
    Sandbox,
    SandboxMetricsResult,
    SaveProcedureTestCaseResult,
    Schedule,
    ScreenshotResult,
    SecretView,
    SignedExecutionReceipt,
    SimulateProcedureResult,
    SlackApprovalsResult,
    Snapshot,
    SshKeyView,
    StackServiceSpec,
    StackView,
    StopResult,
    SubmitProcedureResult,
    TemplateRecord,
    TestAuthorityExtractResult,
    TestSlackApprovalsResult,
    VcrEntry,
    VerifyReceiptResult,
    VlanTailscaleResult,
    VlanView,
    VolumeMountSpec,
    VolumeView,
    WakeResult,
    WebhookTestResult,
    WebhookView,
    WriteFileResult,
    WsTicketResult,
)

DEFAULT_API_URL = "https://api.ring0.run"
DEFAULT_EDGE_URL = "https://on.ring0.run"
_UNSET: Any = object()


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
        retry_after_secs: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body
        self.method = method
        self.path = path
        self.retry_after_secs = retry_after_secs


_RETRYABLE_SERVER_STATUS = frozenset({502, 503, 504})
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_DEFAULT_MAX_RETRY_DELAY_SECS = 60.0
_NUMERIC_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")


def _parse_retry_after_header(value: str | None, *, now: float | None = None) -> float | None:
    if not value:
        return None
    trimmed = value.strip()
    if not trimmed:
        return None
    if _NUMERIC_RETRY_AFTER_RE.match(trimmed):
        secs = float(trimmed)
        return secs if math.isfinite(secs) and secs >= 0 else None
    try:
        dt = email.utils.parsedate_to_datetime(trimmed)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    now_ts = time.time() if now is None else now
    return max(0.0, dt.timestamp() - now_ts)


def _parse_retry_after_body(parsed: Any) -> float | None:
    if isinstance(parsed, dict):
        val = parsed.get("retry_after_secs")
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
            return float(val)
    return None


def _normalize_api_base(url: str) -> str:
    clean = (url or DEFAULT_API_URL).strip().rstrip("/")
    if not clean:
        clean = DEFAULT_API_URL
    if clean.endswith("/api/v1"):
        clean = clean[: -len("/api/v1")]
    return clean


def _normalize_edge_base(url: str) -> str:
    clean = (url or DEFAULT_EDGE_URL).strip().rstrip("/")
    return clean or DEFAULT_EDGE_URL


_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00)", re.IGNORECASE)


def _validate_path_segment(segment: str, name: str = "path segment") -> str:
    """Validate a single URL path segment (ID or slug) before percent-encoding."""
    if not isinstance(segment, str):
        raise Ring0Error(f"Invalid {name}: expected string", code="invalid_argument")
    trimmed = segment.strip()
    if not trimmed:
        raise Ring0Error(f"Invalid {name}: must not be empty", code="invalid_argument")
    if segment in (".", "..") or trimmed in (".", ".."):
        raise Ring0Error(
            f"Invalid {name}: path traversal segments '.' and '..' are not allowed",
            code="invalid_argument",
        )
    if (
        "/" in segment
        or "\\" in segment
        or "?" in segment
        or "#" in segment
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in segment)
        or _ENCODED_TRAVERSAL_RE.search(segment)
    ):
        raise Ring0Error(
            f"Invalid {name}: contains disallowed path separator, control, or encoded traversal characters",
            code="invalid_argument",
        )
    return segment


def _quote(segment: str, name: str = "path segment") -> str:
    return urllib.parse.quote(_validate_path_segment(segment, name), safe="")


def _policy_to_dict(policy: NetworkPolicy | Mapping[str, Any] | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    if isinstance(policy, NetworkPolicy):
        return policy.to_dict()
    return dict(policy)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Bearer API keys are never forwarded to another host or downgraded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) is not permitted by Ring0Client",
            headers,
            fp,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1") or h.startswith("127.")


class Ring0Client:
    """Synchronous zero-dependency Python 3.10+ client for the ring0.run Control Plane API (`/api/v1`)."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        edge_url: str | None = None,
        api_key: str | None = None,
        timeout: float = 60.0,
        retry_attempts: int = 3,
        retry_base_secs: float = 0.5,
        max_retry_delay_secs: float = _DEFAULT_MAX_RETRY_DELAY_SECS,
    ) -> None:
        self.api_url = _normalize_api_base(api_url or os.environ.get("RING0_API_URL", DEFAULT_API_URL))
        self.edge_url = _normalize_edge_base(edge_url or os.environ.get("RING0_EDGE_URL", DEFAULT_EDGE_URL))
        self.api_key = api_key if api_key is not None else os.environ.get("RING0_API_KEY", "")
        parsed_api = urllib.parse.urlparse(self.api_url)
        if self.api_key and parsed_api.scheme == "http" and not _is_loopback_host(parsed_api.hostname):
            raise Ring0Error(
                f"Refusing to send API key over non-loopback plaintext HTTP URL: {self.api_url}",
                code="insecure_api_url",
            )
        self.timeout = timeout
        self.retry_attempts = max(1, int(retry_attempts))
        self.retry_base_secs = max(0.001, float(retry_base_secs))
        self.max_retry_delay_secs = max(0.0, float(max_retry_delay_secs))

    def preview_url(self, sandbox_id: str, port: int, subpath: str = "") -> str:
        """Build the Wake-on-HTTP/WebSocket preview URL for a sandbox port."""
        safe_sandbox_id = _quote(sandbox_id, "sandbox_id")
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            raise Ring0Error(f"invalid port: {port}", code="invalid_argument")
        suffix = ""
        if subpath:
            suffix = subpath if subpath.startswith("/") else f"/{subpath}"
        return f"{self.edge_url}/s/{safe_sandbox_id}/{port}{suffix}"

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
        retry: bool | None = None,
    ) -> Any:
        url = f"{self.api_url}/api/v1{path}"
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"

        req_headers: dict[str, str] = {}
        if headers:
            req_headers.update(headers)
        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers["User-Agent"] = "ring0-sdk-python/0.11.0"  # x-release-please-version
        if auth and self.api_key:
            req_headers["Authorization"] = f"Bearer {self.api_key}"

        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/json"

        eff_timeout = self.timeout if timeout is None else timeout
        eff_retry = (
            retry
            if retry is not None
            else (
                method.upper() in _IDEMPOTENT_METHODS
                or any(k.lower() == "idempotency-key" for k in req_headers)
            )
        )

        status = 0
        payload = b""
        for attempt in range(self.retry_attempts):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=eff_timeout) as resp:
                    status = resp.status
                    payload = resp.read()
                break
            except urllib.error.HTTPError as exc:
                raw_retry_after = exc.headers.get("Retry-After") if exc.headers else None
                with exc:
                    raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                parsed: Any = None
                try:
                    parsed = json.loads(raw_err) if raw_err else None
                except json.JSONDecodeError:
                    parsed = None
                retry_after_secs = _parse_retry_after_header(raw_retry_after)
                if retry_after_secs is None:
                    retry_after_secs = _parse_retry_after_body(parsed)

                if attempt + 1 < self.retry_attempts:
                    if exc.code == 429 and retry_after_secs is not None:
                        delay_secs = min(max(0.0, retry_after_secs), self.max_retry_delay_secs)
                        time.sleep(delay_secs)
                        continue
                    if eff_retry and exc.code in _RETRYABLE_SERVER_STATUS:
                        delay_secs = (
                            min(max(0.0, retry_after_secs), self.max_retry_delay_secs)
                            if retry_after_secs is not None
                            else min(self.retry_base_secs * (2 ** attempt), 10.0)
                        )
                        time.sleep(delay_secs)
                        continue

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
                    retry_after_secs=retry_after_secs,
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

    def create_ws_ticket(self) -> WsTicketResult:
        """POST /api/v1/ws/ticket."""
        data = self._request("POST", "/ws/ticket")
        return WsTicketResult.from_dict(data)

    def get_console_overview(self) -> ConsoleOverview:
        """GET /api/v1/console/overview."""
        data = self._request("GET", "/console/overview")
        return ConsoleOverview.from_dict(data)

    def get_billing_plans(self) -> BillingPlansResult:
        """GET /api/v1/billing/plans (unauthenticated)."""
        data = self._request("GET", "/billing/plans", auth=False)
        return BillingPlansResult.from_dict(data)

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
        template: str | None = None,
        environment: str | None = None,
        third_party: bool | None = None,
        idle_hibernate_secs: int | None = None,
        hard_ttl_secs: int | None = None,
        ttl_action: str | None = None,
        env_vars: Mapping[str, str] | None = None,
        secret_files: list[Mapping[str, Any]] | None = None,
        setup_script: str | None = None,
        ssh_authorized_keys: list[str] | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        max_llm_spend_usd: float | None = None,
        vlan: str | None = None,
        volumes: list[VolumeMountSpec | Mapping[str, Any]] | None = None,
        rewind_buffer_size: int | None = None,
        auto_checkpoint_on_exec: bool | None = None,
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
        if template is not None:
            payload["template"] = template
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
        if secret_files is not None:
            payload["secret_files"] = [dict(f) for f in secret_files]
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if ssh_authorized_keys is not None:
            payload["ssh_authorized_keys"] = list(ssh_authorized_keys)
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        if max_llm_spend_usd is not None:
            payload["max_llm_spend_usd"] = float(max_llm_spend_usd)
        if vlan is not None:
            payload["vlan"] = vlan
        if volumes is not None:
            payload["volumes"] = [
                v.to_dict() if isinstance(v, VolumeMountSpec) else dict(v) for v in volumes
            ]
        if rewind_buffer_size is not None:
            payload["rewind_buffer_size"] = int(rewind_buffer_size)
        if auto_checkpoint_on_exec is not None:
            payload["auto_checkpoint_on_exec"] = bool(auto_checkpoint_on_exec)
        effective_key = idempotency_key or str(uuid.uuid4())
        headers = {"Idempotency-Key": effective_key}
        data = self._request("POST", "/sandboxes", body=payload, headers=headers)
        return Sandbox.from_dict(data)

    def list_sandboxes(
        self,
        *,
        state: str | None = None,
        size: str | None = None,
        name: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> list[Sandbox]:
        """GET /api/v1/sandboxes with optional state/size/name filters and limit/offset pagination."""
        query: dict[str, Any] = {}
        if state is not None:
            query["state"] = state
        if size is not None:
            query["size"] = size
        if name is not None:
            query["name"] = name
        if limit is not None:
            query["limit"] = limit
        if offset is not None:
            query["offset"] = offset
        data = self._request("GET", "/sandboxes", query=query or None)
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

    def resize_sandbox(self, sandbox_id: str, size: str) -> ResizeResult:
        """PATCH /api/v1/sandboxes/{id}/resize."""
        data = self._request(
            "PATCH",
            f"/sandboxes/{_quote(sandbox_id)}/resize",
            body={"size": size},
            timeout=max(self.timeout, 120.0),
        )
        return ResizeResult.from_dict(data)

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
        from_checkpoint_id: str | None = None,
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
        if from_checkpoint_id is not None:
            payload["from_checkpoint_id"] = from_checkpoint_id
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

    def recover_sandbox(
        self,
        sandbox_id: str,
        *,
        snapshot_id: str,
        name: str | None = None,
        idempotency_key: str | None = None,
    ) -> Sandbox:
        """POST /api/v1/sandboxes/{id}/recover."""
        payload: dict[str, Any] = {"snapshot_id": snapshot_id}
        if name is not None:
            payload["name"] = name
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/recover",
            body=payload,
            headers=headers,
        )
        return Sandbox.from_dict(data)

    def get_sandbox_metrics(
        self,
        sandbox_id: str,
        *,
        range: str = "1h",
    ) -> SandboxMetricsResult:
        """GET /api/v1/sandboxes/{id}/metrics."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/metrics",
            query={"range": range},
        )
        return SandboxMetricsResult.from_dict(data)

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
        freeze_on_failure: bool | None = None,
        freeze_ttl_hours: int | None = None,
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
        if freeze_on_failure is not None:
            payload["freeze_on_failure"] = bool(freeze_on_failure)
        if freeze_ttl_hours is not None:
            payload["freeze_ttl_hours"] = int(freeze_ttl_hours)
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

    def get_network_policy_observations(self, sandbox_id: str) -> NetworkPolicyObservationResult:
        """GET /api/v1/sandboxes/{id}/network-policy/observations."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/network-policy/observations",
        )
        return NetworkPolicyObservationResult.from_dict(data)

    def lock_network_policy(
        self,
        sandbox_id: str,
        *,
        allow_domains: list[str] | None = None,
        include_domains: list[str] | None = None,
        allow_empty: bool | None = None,
    ) -> dict[str, Any]:
        """POST /api/v1/sandboxes/{id}/network-policy/lock."""
        payload: dict[str, Any] = {}
        if allow_domains is not None:
            payload["allow_domains"] = list(allow_domains)
        if include_domains is not None:
            payload["include_domains"] = list(include_domains)
        if allow_empty is not None:
            payload["allow_empty"] = bool(allow_empty)
        return dict(
            self._request(
                "POST",
                f"/sandboxes/{_quote(sandbox_id)}/network-policy/lock",
                body=payload,
            )
            or {}
        )

    def allow_network_policy_domain(self, sandbox_id: str, domain: str) -> dict[str, Any]:
        """POST /api/v1/sandboxes/{id}/network-policy/allow-domain."""
        return dict(
            self._request(
                "POST",
                f"/sandboxes/{_quote(sandbox_id)}/network-policy/allow-domain",
                body={"domain": domain},
            )
            or {}
        )

    def relearn_network_policy(
        self,
        sandbox_id: str,
        *,
        window_secs: int | None = None,
        keep_allow_domains: bool | None = None,
    ) -> dict[str, Any]:
        """POST /api/v1/sandboxes/{id}/network-policy/relearn."""
        payload: dict[str, Any] = {}
        if window_secs is not None:
            payload["window_secs"] = int(window_secs)
        if keep_allow_domains is not None:
            payload["keep_allow_domains"] = bool(keep_allow_domains)
        return dict(
            self._request(
                "POST",
                f"/sandboxes/{_quote(sandbox_id)}/network-policy/relearn",
                body=payload,
            )
            or {}
        )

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

    def start_browser(
        self,
        sandbox_id: str,
        *,
        width: int | None = None,
        height: int | None = None,
        fps: int | None = None,
        profile_dir: str | None = None,
        url: str | None = None,
    ) -> BrowserStartResult:
        """POST /api/v1/sandboxes/{id}/browser."""
        payload: dict[str, Any] = {}
        if width is not None:
            payload["width"] = int(width)
        if height is not None:
            payload["height"] = int(height)
        if fps is not None:
            payload["fps"] = int(fps)
        if profile_dir is not None:
            payload["profile_dir"] = profile_dir
        if url is not None:
            payload["url"] = url
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/browser",
            body=payload if payload else None,
        )
        return BrowserStartResult.from_dict(data)

    def stop_browser(self, sandbox_id: str) -> DesktopStopResult:
        """DELETE /api/v1/sandboxes/{id}/browser."""
        data = self._request("DELETE", f"/sandboxes/{_quote(sandbox_id)}/browser")
        return DesktopStopResult.from_dict(data)

    def start_desktop_recording(
        self,
        sandbox_id: str,
        *,
        target: str | None = None,
        fps: int | None = None,
        output_path: str | None = None,
    ) -> DesktopRecordResult:
        """POST /api/v1/sandboxes/{id}/desktop/record."""
        payload: dict[str, Any] = {}
        if target is not None:
            payload["target"] = target
        if fps is not None:
            payload["fps"] = int(fps)
        if output_path is not None:
            payload["output_path"] = output_path
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/record",
            body=payload if payload else None,
        )
        return DesktopRecordResult.from_dict(data)

    def stop_desktop_recording(
        self,
        sandbox_id: str,
        *,
        target: str | None = None,
    ) -> DesktopRecordResult:
        """DELETE /api/v1/sandboxes/{id}/desktop/record."""
        data = self._request(
            "DELETE",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/record",
            query={"target": target} if target is not None else None,
        )
        return DesktopRecordResult.from_dict(data)

    def get_desktop_recording_status(
        self,
        sandbox_id: str,
        *,
        target: str | None = None,
    ) -> DesktopRecordResult:
        """GET /api/v1/sandboxes/{id}/desktop/record."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/record",
            query={"target": target} if target is not None else None,
        )
        return DesktopRecordResult.from_dict(data)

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

    def list_environments(self) -> list[EnvironmentView]:
        """GET /api/v1/environments."""
        data = self._request("GET", "/environments")
        items = data.get("environments", []) if isinstance(data, Mapping) else data
        return [EnvironmentView.from_dict(item) for item in items]

    def get_environment(self, name: str) -> EnvironmentView:
        """GET /api/v1/environments/{name}."""
        data = self._request("GET", f"/environments/{_quote(name)}")
        return EnvironmentView.from_dict(data)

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

    def delete_environment(self, name: str) -> None:
        """DELETE /api/v1/environments/{name} (204 No Content)."""
        self._request("DELETE", f"/environments/{_quote(name)}", expect_empty=True)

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

    def list_webhooks(self) -> list[WebhookView]:
        """GET /api/v1/webhooks."""
        data = self._request("GET", "/webhooks")
        items = data.get("webhooks", []) if isinstance(data, Mapping) else data
        return [WebhookView.from_dict(item) for item in items]

    def create_webhook(
        self,
        *,
        url: str,
        events: list[str],
        enabled: bool | None = None,
    ) -> WebhookView:
        """POST /api/v1/webhooks."""
        payload: dict[str, Any] = {"url": url, "events": list(events)}
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        data = self._request("POST", "/webhooks", body=payload)
        return WebhookView.from_dict(data)

    def rotate_webhook(self, webhook_id: str) -> WebhookView:
        """POST /api/v1/webhooks/{id}/rotate."""
        data = self._request("POST", f"/webhooks/{_quote(webhook_id)}/rotate")
        return WebhookView.from_dict(data)

    def test_webhook(self, webhook_id: str) -> WebhookTestResult:
        """POST /api/v1/webhooks/{id}/test."""
        data = self._request("POST", f"/webhooks/{_quote(webhook_id)}/test")
        return WebhookTestResult.from_dict(data)

    def delete_webhook(self, webhook_id: str) -> None:
        """DELETE /api/v1/webhooks/{id} (204 No Content)."""
        self._request("DELETE", f"/webhooks/{_quote(webhook_id)}", expect_empty=True)

    def list_audit_logs(
        self,
        *,
        limit: int | None = None,
        offset: int | None = None,
        sandbox_id: str | None = None,
        action: str | None = None,
    ) -> list[AuditLogRecord]:
        """GET /api/v1/audit-logs."""
        data = self._request(
            "GET",
            "/audit-logs",
            query={"limit": limit, "offset": offset, "sandbox_id": sandbox_id, "action": action},
        )
        items = data.get("audit_logs", []) if isinstance(data, Mapping) else data
        return [AuditLogRecord.from_dict(item) for item in items]

    # ------------------------------------------------------------------
    # API Keys (including Auto-Scoping) & Organizations
    # ------------------------------------------------------------------

    def list_api_keys(self) -> list[ApiKeyView]:
        """GET /api/v1/api-keys."""
        data = self._request("GET", "/api-keys")
        items = data.get("api_keys", []) if isinstance(data, Mapping) else data
        return [ApiKeyView.from_dict(item) for item in items]

    def create_api_key(
        self,
        *,
        name: str,
        scopes: list[str] | None = None,
        org_id: str | None = None,
        plan: str | None = None,
        expires_in_days: int | None = None,
        auto_scope_days: int | None = None,
        include_admin_scopes: bool | None = None,
    ) -> ApiKeyView:
        """POST /api/v1/api-keys."""
        payload: dict[str, Any] = {"name": name}
        if scopes is not None:
            payload["scopes"] = list(scopes)
        if org_id is not None:
            payload["org_id"] = org_id
        if plan is not None:
            payload["plan"] = plan
        if expires_in_days is not None:
            payload["expires_in_days"] = int(expires_in_days)
        if auto_scope_days is not None:
            payload["auto_scope_days"] = int(auto_scope_days)
        if include_admin_scopes is not None:
            payload["include_admin_scopes"] = bool(include_admin_scopes)
        data = self._request("POST", "/api-keys", body=payload)
        return ApiKeyView.from_dict(data)

    def lock_api_key(self, key_id: str, *, scopes: list[str] | None = None) -> ApiKeyView:
        """POST /api/v1/api-keys/{id}/lock."""
        payload: dict[str, Any] = {}
        if scopes:
            payload["scopes"] = list(scopes)
        data = self._request("POST", f"/api-keys/{_quote(key_id)}/lock", body=payload)
        return ApiKeyView.from_dict(data)

    def relearn_api_key(self, key_id: str, *, window_days: int | None = None) -> ApiKeyView:
        """POST /api/v1/api-keys/{id}/relearn."""
        payload: dict[str, Any] = {}
        if window_days is not None:
            payload["window_days"] = int(window_days)
        data = self._request("POST", f"/api-keys/{_quote(key_id)}/relearn", body=payload)
        return ApiKeyView.from_dict(data)

    def update_api_key_scopes(
        self,
        key_id: str,
        *,
        scopes: list[str] | None = None,
        add_scopes: list[str] | None = None,
        remove_scopes: list[str] | None = None,
    ) -> ApiKeyView:
        """PATCH /api/v1/api-keys/{id}/scopes."""
        payload: dict[str, Any] = {}
        if scopes is not None:
            payload["scopes"] = list(scopes)
        if add_scopes is not None:
            payload["add_scopes"] = list(add_scopes)
        if remove_scopes is not None:
            payload["remove_scopes"] = list(remove_scopes)
        data = self._request("PATCH", f"/api-keys/{_quote(key_id)}/scopes", body=payload)
        return ApiKeyView.from_dict(data)

    def revoke_api_key(self, key_id: str) -> None:
        """DELETE /api/v1/api-keys/{id} (204 No Content)."""
        self._request("DELETE", f"/api-keys/{_quote(key_id)}", expect_empty=True)

    def list_orgs(self) -> tuple[str, list[OrgSummaryView]]:
        """GET /api/v1/orgs. Returns `(active_org_id, orgs)`."""
        data = self._request("GET", "/orgs")
        active = str(data.get("active_org_id", ""))
        orgs = [OrgSummaryView.from_dict(item) for item in (data.get("orgs") or [])]
        return active, orgs

    def create_org(self, *, name: str) -> OrgSummaryView:
        """POST /api/v1/orgs."""
        data = self._request("POST", "/orgs", body={"name": name.strip()})
        raw = data.get("org") if isinstance(data, Mapping) and "org" in data else data
        return OrgSummaryView.from_dict(raw)

    def update_org(
        self,
        org_id: str,
        *,
        name: str | None = None,
        auto_attach_default_vlan: bool | None = None,
    ) -> OrgSummaryView:
        """PATCH /api/v1/orgs/{id}."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if auto_attach_default_vlan is not None:
            payload["auto_attach_default_vlan"] = bool(auto_attach_default_vlan)
        data = self._request("PATCH", f"/orgs/{_quote(org_id)}", body=payload)
        raw = data.get("org") if isinstance(data, Mapping) and "org" in data else data
        return OrgSummaryView.from_dict(raw)

    def delete_org(self, org_id_or_slug: str) -> dict[str, Any]:
        """DELETE /api/v1/orgs/{id}."""
        return dict(self._request("DELETE", f"/orgs/{_quote(org_id_or_slug)}") or {})

    def set_active_org(self, org_id_or_slug: str) -> dict[str, Any]:
        """POST /api/v1/orgs/active."""
        return dict(
            self._request("POST", "/orgs/active", body={"org_id": org_id_or_slug.strip()}) or {}
        )

    # ------------------------------------------------------------------
    # Private Networking VLANs
    # ------------------------------------------------------------------

    def list_vlans(self) -> list[VlanView]:
        """GET /api/v1/vlans."""
        data = self._request("GET", "/vlans")
        items = data.get("vlans", []) if isinstance(data, Mapping) else data
        return [VlanView.from_dict(item) for item in items]

    def create_vlan(self, *, name: str, slug: str | None = None) -> VlanView:
        """POST /api/v1/vlans."""
        payload: dict[str, Any] = {"name": name.strip()}
        if slug is not None and slug.strip():
            payload["slug"] = slug.strip()
        data = self._request("POST", "/vlans", body=payload)
        raw = data.get("vlan") if isinstance(data, Mapping) and "vlan" in data else data
        return VlanView.from_dict(raw)

    def delete_vlan(self, id_or_slug: str) -> dict[str, Any]:
        """DELETE /api/v1/vlans/{id}."""
        return dict(self._request("DELETE", f"/vlans/{_quote(id_or_slug)}") or {})

    def get_vlan_tailscale(self, id_or_slug: str) -> VlanTailscaleResult:
        """GET /api/v1/vlans/{id}/tailscale."""
        data = self._request("GET", f"/vlans/{_quote(id_or_slug)}/tailscale")
        return VlanTailscaleResult.from_dict(data or {})

    def configure_vlan_tailscale(
        self,
        id_or_slug: str,
        *,
        auth_key: str | None = None,
        hostname: str | None = None,
        advertise_vlan_routes: bool | None = None,
        accept_tailnet_routes: bool | None = None,
        allowed_tailnet_cidrs: list[str] | None = None,
    ) -> VlanTailscaleResult:
        """PUT /api/v1/vlans/{id}/tailscale."""
        payload: dict[str, Any] = {}
        if auth_key is not None:
            payload["auth_key"] = auth_key
        if hostname is not None:
            payload["hostname"] = hostname
        if advertise_vlan_routes is not None:
            payload["advertise_vlan_routes"] = bool(advertise_vlan_routes)
        if accept_tailnet_routes is not None:
            payload["accept_tailnet_routes"] = bool(accept_tailnet_routes)
        if allowed_tailnet_cidrs is not None:
            payload["allowed_tailnet_cidrs"] = list(allowed_tailnet_cidrs)
        data = self._request("PUT", f"/vlans/{_quote(id_or_slug)}/tailscale", body=payload)
        return VlanTailscaleResult.from_dict(data or {})

    def disconnect_vlan_tailscale(self, id_or_slug: str) -> DisconnectVlanTailscaleResult:
        """DELETE /api/v1/vlans/{id}/tailscale."""
        data = self._request("DELETE", f"/vlans/{_quote(id_or_slug)}/tailscale")
        return DisconnectVlanTailscaleResult.from_dict(data or {})

    def attach_sandbox_vlan(self, sandbox_id: str, vlan: str) -> Sandbox:
        """POST /api/v1/sandboxes/{id}/vlan."""
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/vlan",
            body={"vlan": vlan.strip()},
        )
        raw = data.get("sandbox") if isinstance(data, Mapping) and "sandbox" in data else data
        return Sandbox.from_dict(raw)

    def detach_sandbox_vlan(self, sandbox_id: str) -> Sandbox:
        """DELETE /api/v1/sandboxes/{id}/vlan."""
        data = self._request("DELETE", f"/sandboxes/{_quote(sandbox_id)}/vlan")
        raw = data.get("sandbox") if isinstance(data, Mapping) and "sandbox" in data else data
        return Sandbox.from_dict(raw)

    # ------------------------------------------------------------------
    # Signed Execution Receipts
    # ------------------------------------------------------------------

    def get_receipt_jwks(self) -> ReceiptJwks:
        """GET /api/v1/.well-known/ring0-receipt-keys.json (unauthenticated JWKS)."""
        data = self._request("GET", "/.well-known/ring0-receipt-keys.json", auth=False)
        return ReceiptJwks.from_dict(data)

    def list_org_receipts(self, *, limit: int = 50) -> list[SignedExecutionReceipt]:
        """GET /api/v1/receipts."""
        clamped = max(1, min(200, int(limit)))
        data = self._request("GET", "/receipts", query={"limit": clamped})
        items = data.get("receipts", []) if isinstance(data, Mapping) else data
        return [SignedExecutionReceipt.from_dict(item) for item in items]

    def list_sandbox_receipts(
        self, sandbox_id: str, *, limit: int = 50
    ) -> list[SignedExecutionReceipt]:
        """GET /api/v1/sandboxes/{id}/receipts."""
        clamped = max(1, min(200, int(limit)))
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/receipts",
            query={"limit": clamped},
        )
        items = data.get("receipts", []) if isinstance(data, Mapping) else data
        return [SignedExecutionReceipt.from_dict(item) for item in items]

    def get_receipt(self, receipt_id: str) -> SignedExecutionReceipt:
        """GET /api/v1/receipts/{receipt_id}."""
        data = self._request("GET", f"/receipts/{_quote(receipt_id)}")
        return SignedExecutionReceipt.from_dict(data)

    def issue_sandbox_receipt(
        self,
        sandbox_id: str,
        *,
        workspace_diff_sha256: str | None = None,
    ) -> SignedExecutionReceipt:
        """POST /api/v1/sandboxes/{id}/receipt."""
        payload: dict[str, Any] = {}
        if workspace_diff_sha256 is not None:
            payload["workspace_diff_sha256"] = workspace_diff_sha256
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/receipt",
            body=payload,
        )
        return SignedExecutionReceipt.from_dict(data)

    def verify_receipt_envelope(
        self, envelope: DsseEnvelope | Mapping[str, Any]
    ) -> VerifyReceiptResult:
        """POST /api/v1/receipts/verify."""
        env_dict = envelope.to_dict() if isinstance(envelope, DsseEnvelope) else dict(envelope)
        data = self._request("POST", "/receipts/verify", body={"envelope": env_dict})
        return VerifyReceiptResult.from_dict(data)

    # ------------------------------------------------------------------
    # Speculative Branching (Races & Shared Tree Spend Caps)
    # ------------------------------------------------------------------

    def start_race(
        self,
        sandbox_id: str,
        *,
        count: int,
        name: str | None = None,
        mode: str | None = None,
        labels: list[str] | None = None,
        max_compute_cost_usd: float | None = None,
        max_llm_spend_usd: float | None = None,
        budgets: list[BudgetRule | Mapping[str, Any]] | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        from_checkpoint_id: str | None = None,
    ) -> RaceView:
        """POST /api/v1/sandboxes/{id}/race."""
        payload: dict[str, Any] = {"count": int(count)}
        if name is not None:
            payload["name"] = name
        if mode is not None:
            payload["mode"] = mode
        if labels is not None:
            payload["labels"] = list(labels)
        if max_compute_cost_usd is not None:
            payload["max_compute_cost_usd"] = float(max_compute_cost_usd)
        if max_llm_spend_usd is not None:
            payload["max_llm_spend_usd"] = float(max_llm_spend_usd)
        if budgets is not None:
            payload["budgets"] = [
                b.to_dict() if isinstance(b, BudgetRule) else dict(b) for b in budgets
            ]
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        if from_checkpoint_id is not None:
            payload["from_checkpoint_id"] = from_checkpoint_id
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/race",
            body=payload,
            timeout=max(self.timeout, 120.0),
        )
        return RaceView.from_dict(data)

    def list_races(self, *, limit: int = 50) -> list[RaceView]:
        """GET /api/v1/races."""
        clamped = max(1, min(200, int(limit)))
        data = self._request("GET", "/races", query={"limit": clamped})
        items = data.get("races", []) if isinstance(data, Mapping) else data
        return [RaceView.from_dict(item) for item in items]

    def get_race(self, race_id: str) -> RaceView:
        """GET /api/v1/races/{race_id}."""
        data = self._request("GET", f"/races/{_quote(race_id)}")
        return RaceView.from_dict(data)

    def get_race_diffs(self, race_id: str, *, path: str = "/workspace") -> RaceDiffsResult:
        """GET /api/v1/races/{race_id}/diffs."""
        data = self._request(
            "GET",
            f"/races/{_quote(race_id)}/diffs",
            query={"path": path.strip() or "/workspace"},
        )
        return RaceDiffsResult.from_dict(data)

    def promote_race(
        self,
        race_id: str,
        *,
        winner_sandbox_id: str,
        workspace_diff_sha256: str | None = None,
        keep_losers: bool = False,
    ) -> PromoteRaceResult:
        """POST /api/v1/races/{race_id}/promote."""
        payload: dict[str, Any] = {
            "winner_sandbox_id": winner_sandbox_id,
            "keep_losers": bool(keep_losers),
        }
        if workspace_diff_sha256 is not None:
            payload["workspace_diff_sha256"] = workspace_diff_sha256
        data = self._request("POST", f"/races/{_quote(race_id)}/promote", body=payload)
        return PromoteRaceResult.from_dict(data)

    def cancel_race(
        self,
        race_id: str,
        *,
        keep_branches: bool = False,
        purge: bool = False,
    ) -> CancelRaceResult:
        """DELETE /api/v1/races/{race_id}."""
        query: dict[str, str] = {}
        if keep_branches:
            query["keep_branches"] = "true"
        if purge:
            query["purge"] = "true"
        data = self._request(
            "DELETE",
            f"/races/{_quote(race_id)}",
            query=query or None,
        )
        return CancelRaceResult.from_dict(data or {})

    # ------------------------------------------------------------------
    # Forkable Multi-VM Stacks
    # ------------------------------------------------------------------

    def list_stacks(self) -> list[StackView]:
        """GET /api/v1/stacks."""
        data = self._request("GET", "/stacks")
        items = data.get("stacks", []) if isinstance(data, Mapping) else data
        return [StackView.from_dict(item) for item in items]

    def get_stack(self, stack_id: str) -> StackView:
        """GET /api/v1/stacks/{stack_id}."""
        data = self._request("GET", f"/stacks/{_quote(stack_id)}")
        return StackView.from_dict(data)

    def create_stack(
        self,
        *,
        name: str,
        services: list[StackServiceSpec | Mapping[str, Any]],
    ) -> StackView:
        """POST /api/v1/stacks."""
        payload = {
            "name": name,
            "services": [
                s.to_dict() if isinstance(s, StackServiceSpec) else dict(s) for s in services
            ],
        }
        data = self._request(
            "POST",
            "/stacks",
            body=payload,
            timeout=max(self.timeout, 180.0),
        )
        return StackView.from_dict(data)

    def hibernate_stack(self, stack_id: str) -> StackView:
        """POST /api/v1/stacks/{stack_id}/hibernate."""
        data = self._request(
            "POST",
            f"/stacks/{_quote(stack_id)}/hibernate",
            body={},
            timeout=max(self.timeout, 120.0),
        )
        return StackView.from_dict(data)

    def wake_stack(self, stack_id: str) -> StackView:
        """POST /api/v1/stacks/{stack_id}/wake."""
        data = self._request(
            "POST",
            f"/stacks/{_quote(stack_id)}/wake",
            body={},
            timeout=max(self.timeout, 120.0),
        )
        return StackView.from_dict(data)

    def fork_stack(
        self,
        stack_id: str,
        *,
        name: str | None = None,
        mode: str | None = None,
    ) -> StackView:
        """POST /api/v1/stacks/{stack_id}/fork."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if mode is not None:
            payload["mode"] = mode
        data = self._request(
            "POST",
            f"/stacks/{_quote(stack_id)}/fork",
            body=payload,
            timeout=max(self.timeout, 180.0),
        )
        return StackView.from_dict(data)

    def delete_stack(self, stack_id: str) -> dict[str, Any]:
        """DELETE /api/v1/stacks/{stack_id}."""
        return dict(self._request("DELETE", f"/stacks/{_quote(stack_id)}") or {})

    # ------------------------------------------------------------------
    # Host-Side CoW Base Volumes
    # ------------------------------------------------------------------

    def list_volumes(self) -> list[VolumeView]:
        """GET /api/v1/volumes."""
        data = self._request("GET", "/volumes")
        items = data.get("volumes", []) if isinstance(data, Mapping) else data
        return [VolumeView.from_dict(item) for item in items]

    def get_volume(self, id_or_slug: str) -> VolumeView:
        """GET /api/v1/volumes/{id}."""
        data = self._request("GET", f"/volumes/{_quote(id_or_slug)}")
        return VolumeView.from_dict(data)

    def create_volume(
        self,
        *,
        name: str,
        size_gib: int | None = None,
        region: str | None = None,
        tainted: bool | None = None,
        dlp_action: str | None = None,
        dlp_detect_pii: bool | None = None,
        dlp_exempt_domains: list[str] | None = None,
        dlp_canaries: list[str] | None = None,
    ) -> VolumeView:
        """POST /api/v1/volumes."""
        payload: dict[str, Any] = {"name": name}
        if size_gib is not None:
            payload["size_gib"] = int(size_gib)
        if region is not None:
            payload["region"] = region
        if tainted is not None:
            payload["tainted"] = bool(tainted)
        if dlp_action is not None:
            payload["dlp_action"] = dlp_action
        if dlp_detect_pii is not None:
            payload["dlp_detect_pii"] = bool(dlp_detect_pii)
        if dlp_exempt_domains is not None:
            payload["dlp_exempt_domains"] = list(dlp_exempt_domains)
        if dlp_canaries is not None:
            payload["dlp_canaries"] = list(dlp_canaries)
        data = self._request("POST", "/volumes", body=payload)
        return VolumeView.from_dict(data)

    def update_volume(
        self,
        id_or_slug: str,
        *,
        tainted: bool | None = None,
        dlp_action: str | None = None,
        dlp_detect_pii: bool | None = None,
        dlp_exempt_domains: list[str] | None = None,
        dlp_canaries: list[str] | None = None,
        reindex: bool | None = None,
    ) -> VolumeView:
        """PATCH /api/v1/volumes/{id}."""
        payload: dict[str, Any] = {}
        if tainted is not None:
            payload["tainted"] = bool(tainted)
        if dlp_action is not None:
            payload["dlp_action"] = dlp_action
        if dlp_detect_pii is not None:
            payload["dlp_detect_pii"] = bool(dlp_detect_pii)
        if dlp_exempt_domains is not None:
            payload["dlp_exempt_domains"] = list(dlp_exempt_domains)
        if dlp_canaries is not None:
            payload["dlp_canaries"] = list(dlp_canaries)
        if reindex is not None:
            payload["reindex"] = bool(reindex)
        data = self._request("PATCH", f"/volumes/{_quote(id_or_slug)}", body=payload)
        return VolumeView.from_dict(data)

    def snapshot_volume(
        self,
        id_or_slug: str,
        *,
        sandbox_id: str,
        revision: str | None = None,
    ) -> VolumeView:
        """POST /api/v1/volumes/{id}/snapshot."""
        payload: dict[str, Any] = {"sandbox_id": sandbox_id}
        if revision is not None:
            payload["revision"] = revision
        data = self._request(
            "POST",
            f"/volumes/{_quote(id_or_slug)}/snapshot",
            body=payload,
            timeout=max(self.timeout, 180.0),
        )
        return VolumeView.from_dict(data)

    def delete_volume(self, id_or_slug: str) -> dict[str, Any]:
        """DELETE /api/v1/volumes/{id}."""
        return dict(self._request("DELETE", f"/volumes/{_quote(id_or_slug)}") or {})

    # ------------------------------------------------------------------
    # GitHub Actions Ephemeral Runners
    # ------------------------------------------------------------------

    def list_github_actions_integrations(self) -> list[dict[str, Any]]:
        """GET /api/v1/integrations/github-actions."""
        data = self._request("GET", "/integrations/github-actions")
        items = data.get("integrations", []) if isinstance(data, Mapping) else data
        return [dict(item) for item in items]

    def create_github_actions_integration(
        self,
        payload: Mapping[str, Any],
        *,
        freeze_on_failure: bool | None = None,
        freeze_ttl_hours: int | None = None,
        allow_public_repos: bool | None = None,
        allow_fork_prs: bool | None = None,
    ) -> dict[str, Any]:
        """POST /api/v1/integrations/github-actions."""
        body = dict(payload)
        if freeze_on_failure is not None:
            body["freeze_on_failure"] = bool(freeze_on_failure)
        if freeze_ttl_hours is not None:
            body["freeze_ttl_hours"] = int(freeze_ttl_hours)
        if allow_public_repos is not None:
            body["allow_public_repos"] = bool(allow_public_repos)
        if allow_fork_prs is not None:
            body["allow_fork_prs"] = bool(allow_fork_prs)
        return dict(self._request("POST", "/integrations/github-actions", body=body) or {})

    def get_github_actions_integration(self, integration_id: str) -> dict[str, Any]:
        """GET /api/v1/integrations/github-actions/{id}."""
        return dict(
            self._request("GET", f"/integrations/github-actions/{_quote(integration_id)}") or {}
        )

    def update_github_actions_integration(
        self,
        integration_id: str,
        payload: Mapping[str, Any],
        *,
        freeze_on_failure: bool | None = None,
        freeze_ttl_hours: int | None = None,
        allow_public_repos: bool | None = None,
        allow_fork_prs: bool | None = None,
    ) -> dict[str, Any]:
        """PATCH /api/v1/integrations/github-actions/{id}."""
        body = dict(payload)
        if freeze_on_failure is not None:
            body["freeze_on_failure"] = bool(freeze_on_failure)
        if freeze_ttl_hours is not None:
            body["freeze_ttl_hours"] = int(freeze_ttl_hours)
        if allow_public_repos is not None:
            body["allow_public_repos"] = bool(allow_public_repos)
        if allow_fork_prs is not None:
            body["allow_fork_prs"] = bool(allow_fork_prs)
        return dict(
            self._request(
                "PATCH",
                f"/integrations/github-actions/{_quote(integration_id)}",
                body=body,
            )
            or {}
        )

    def delete_github_actions_integration(self, integration_id: str) -> dict[str, Any]:
        """DELETE /api/v1/integrations/github-actions/{id}."""
        data = self._request("DELETE", f"/integrations/github-actions/{_quote(integration_id)}")
        return dict(data) if isinstance(data, Mapping) else {"deleted": True, "id": integration_id}

    def list_github_actions_jobs(self, integration_id: str) -> list[dict[str, Any]]:
        """GET /api/v1/integrations/github-actions/{id}/jobs."""
        data = self._request("GET", f"/integrations/github-actions/{_quote(integration_id)}/jobs")
        items = data.get("jobs", []) if isinstance(data, Mapping) else data
        return [dict(item) for item in items]

    def list_all_gha_jobs(
        self,
        *,
        limit: int | None = None,
        offset: int | None = None,
        status: str | None = None,
        repo: str | None = None,
        q: str | None = None,
        sort: str | None = None,
    ) -> list[dict[str, Any]]:
        """GET /api/v1/integrations/github-actions/jobs."""
        data = self._request(
            "GET",
            "/integrations/github-actions/jobs",
            query={
                "limit": limit,
                "offset": offset,
                "status": status,
                "repo": repo,
                "q": q,
                "sort": sort,
            },
        )
        items = data.get("jobs", []) if isinstance(data, Mapping) else data
        return [dict(item) for item in items]

    def get_gha_job_detail(self, job_id: str) -> dict[str, Any]:
        """GET /api/v1/integrations/github-actions/jobs/{job_id}."""
        return dict(
            self._request("GET", f"/integrations/github-actions/jobs/{_quote(job_id)}") or {}
        )

    # ------------------------------------------------------------------
    # Account, Billing Checkout/Portal, Prompt, Environments, OAuth & GitHub App
    # ------------------------------------------------------------------

    def get_me(self) -> dict[str, Any]:
        """GET /api/v1/auth/me."""
        return dict(self._request("GET", "/auth/me") or {})

    def create_billing_checkout(
        self,
        *,
        plan: str | None = None,
        topup_usd: float | None = None,
        success_url: str | None = None,
        cancel_url: str | None = None,
    ) -> BillingSessionUrlResult:
        """POST /api/v1/billing/checkout."""
        if plan is not None and plan not in ("indie", "pro", "scale"):
            raise ValueError("Choose indie, pro or scale.")
        payload: dict[str, Any] = {}
        if plan is not None:
            payload["plan"] = plan
        if topup_usd is not None:
            payload["topup_usd"] = float(topup_usd)
        if success_url is not None:
            payload["success_url"] = success_url
        if cancel_url is not None:
            payload["cancel_url"] = cancel_url
        data = self._request("POST", "/billing/checkout", body=payload)
        return BillingSessionUrlResult.from_dict(data or {})

    def create_billing_portal(
        self,
        *,
        return_url: str | None = None,
    ) -> BillingSessionUrlResult:
        """POST /api/v1/billing/portal."""
        payload: dict[str, Any] = {}
        if return_url is not None:
            payload["return_url"] = return_url
        data = self._request("POST", "/billing/portal", body=payload)
        return BillingSessionUrlResult.from_dict(data or {})

    def prompt_sandbox(
        self,
        sandbox_id: str,
        prompt: str,
        *,
        agent: str | None = None,
        thread_id: str | None = None,
        model: str | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_secs: int | None = None,
    ) -> str:
        """POST /api/v1/sandboxes/{id}/prompt (returns raw SSE response text)."""
        payload: dict[str, Any] = {"prompt": prompt}
        if agent is not None:
            payload["agent"] = agent
        if thread_id is not None:
            payload["thread_id"] = thread_id
        if model is not None:
            payload["model"] = model
        if cwd is not None:
            payload["cwd"] = cwd
        if env is not None:
            payload["env"] = dict(env)
        if timeout_secs is not None:
            payload["timeout_secs"] = int(timeout_secs)
        eff_timeout = (
            max(self.timeout, float(timeout_secs + 15))
            if timeout_secs is not None and timeout_secs > 0
            else self.timeout
        )
        raw: bytes = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/prompt",
            body=payload,
            headers={"Accept": "text/event-stream"},
            raw_bytes=True,
            timeout=eff_timeout,
        )
        return raw.decode("utf-8", errors="replace")

    def create_environment(
        self,
        name: str,
        *,
        repos: list[str] | None = None,
        env_vars: Mapping[str, str] | None = None,
        secret_files: list[Mapping[str, Any]] | None = None,
        setup_script: str | None = None,
        safe_for_third_parties: bool | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        default_vlan_id: str | None = None,
    ) -> EnvironmentView:
        """POST /api/v1/environments."""
        payload: dict[str, Any] = {"name": name}
        if repos is not None:
            payload["repos"] = list(repos)
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if secret_files is not None:
            payload["secret_files"] = [dict(sf) for sf in secret_files]
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if safe_for_third_parties is not None:
            payload["safe_for_third_parties"] = bool(safe_for_third_parties)
        if network_policy is not None:
            payload["network_policy"] = (
                network_policy.to_dict()
                if isinstance(network_policy, NetworkPolicy)
                else dict(network_policy)
            )
        if default_vlan_id is not None:
            payload["default_vlan_id"] = default_vlan_id
        data = self._request("POST", "/environments", body=payload)
        return EnvironmentView.from_dict(data)

    def list_oauth_grants(self) -> list[OAuthGrantView]:
        """GET /api/v1/oauth/grants."""
        data = self._request("GET", "/oauth/grants")
        items = data.get("grants", []) if isinstance(data, Mapping) else (data or [])
        return [OAuthGrantView.from_dict(item) for item in items]

    def revoke_oauth_grant(self, grant_id: str) -> RevokeOAuthGrantResult:
        """DELETE /api/v1/oauth/grants/{id}."""
        data = self._request("DELETE", f"/oauth/grants/{_quote(grant_id)}")
        if isinstance(data, Mapping):
            return RevokeOAuthGrantResult.from_dict(data)
        return RevokeOAuthGrantResult(revoked=True, id=grant_id)

    def get_github_app_status(self) -> dict[str, Any]:
        """GET /api/v1/integrations/github-app/status."""
        return dict(self._request("GET", "/integrations/github-app/status") or {})

    def list_github_app_installation_repos(
        self,
        installation_id: int,
        *,
        install_state: str | None = None,
        code: str | None = None,
    ) -> dict[str, Any]:
        """GET /api/v1/integrations/github-app/installations/{installation_id}/repos."""
        return dict(
            self._request(
                "GET",
                f"/integrations/github-app/installations/{int(installation_id)}/repos",
                query={"install_state": install_state, "code": code},
            )
            or {}
        )

    def link_github_app_installation(
        self,
        installation_id: int,
        *,
        install_state: str | None = None,
        code: str | None = None,
        link_token: str | None = None,
        name: str | None = None,
        default_size: str | None = None,
        required_labels: list[str] | None = None,
        selected_repos: list[str] | None = None,
        cache_snapshot_id: str | None = None,
        enable_nested_kvm: bool | None = None,
        runner_group_id: int | None = None,
        runner_version: str | None = None,
        auto_terminate_on_complete: bool | None = None,
        allow_public_repos: bool | None = None,
        allow_fork_prs: bool | None = None,
    ) -> dict[str, Any]:
        """POST /api/v1/integrations/github-app/installations/link."""
        payload: dict[str, Any] = {"installation_id": int(installation_id)}
        if install_state is not None:
            payload["install_state"] = install_state
        if code is not None:
            payload["code"] = code
        if link_token is not None:
            payload["link_token"] = link_token
        if name is not None:
            payload["name"] = name
        if default_size is not None:
            payload["default_size"] = default_size
        if required_labels is not None:
            payload["required_labels"] = list(required_labels)
        if selected_repos is not None:
            payload["selected_repos"] = list(selected_repos)
        if cache_snapshot_id is not None:
            payload["cache_snapshot_id"] = cache_snapshot_id
        if enable_nested_kvm is not None:
            payload["enable_nested_kvm"] = bool(enable_nested_kvm)
        if runner_group_id is not None:
            payload["runner_group_id"] = int(runner_group_id)
        if runner_version is not None:
            payload["runner_version"] = runner_version
        if auto_terminate_on_complete is not None:
            payload["auto_terminate_on_complete"] = bool(auto_terminate_on_complete)
        if allow_public_repos is not None:
            payload["allow_public_repos"] = bool(allow_public_repos)
        if allow_fork_prs is not None:
            payload["allow_fork_prs"] = bool(allow_fork_prs)
        return dict(
            self._request("POST", "/integrations/github-app/installations/link", body=payload) or {}
        )

    # ------------------------------------------------------------------
    # Live Crash Debug Artifacts, Doom-Loop Guardrail, Checkpoints & VCR
    # ------------------------------------------------------------------

    def freeze_debug_artifact(
        self,
        sandbox_id: str,
        *,
        include_ram: bool | None = None,
        reason: str | None = None,
        exit_code: int | None = None,
        ttl_hours: int | None = None,
    ) -> FreezeDebugResult:
        """POST /api/v1/sandboxes/{id}/freeze-debug."""
        payload: dict[str, Any] = {}
        if include_ram is not None:
            payload["include_ram"] = bool(include_ram)
        if reason is not None:
            payload["reason"] = reason
        if exit_code is not None:
            payload["exit_code"] = int(exit_code)
        if ttl_hours is not None:
            payload["ttl_hours"] = int(ttl_hours)
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/freeze-debug",
            body=payload if payload else None,
            timeout=max(self.timeout, 120.0),
        )
        return FreezeDebugResult.from_dict(data)

    def debug_fork_receipt(
        self,
        receipt_id: str,
        *,
        name: str | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
    ) -> DebugForkResult:
        """POST /api/v1/receipts/{receipt_id}/debug-fork."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        data = self._request(
            "POST",
            f"/receipts/{_quote(receipt_id)}/debug-fork",
            body=payload if payload else None,
            timeout=max(self.timeout, 120.0),
        )
        return DebugForkResult.from_dict(data)

    def list_debug_artifacts(self) -> list[DebugArtifact]:
        """GET /api/v1/debug-artifacts."""
        data = self._request("GET", "/debug-artifacts")
        items = data.get("debug_artifacts", []) if isinstance(data, Mapping) else (data or [])
        return [DebugArtifact.from_dict(item) for item in items]

    def delete_debug_artifact(self, artifact_id: str) -> None:
        """DELETE /api/v1/debug-artifacts/{artifact_id} (204 No Content)."""
        self._request("DELETE", f"/debug-artifacts/{_quote(artifact_id)}", expect_empty=True)

    def reset_doom_loop(self, sandbox_id: str) -> ResetDoomLoopResult:
        """POST /api/v1/sandboxes/{id}/doom-loop/reset."""
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/doom-loop/reset")
        return ResetDoomLoopResult.from_dict(data or {"sandbox_id": sandbox_id, "reset": False})

    def create_checkpoint(
        self,
        sandbox_id: str,
        *,
        label: str | None = None,
        include_ram: bool | None = None,
        trigger: str | None = None,
    ) -> CreateCheckpointResult:
        """POST /api/v1/sandboxes/{id}/checkpoints."""
        payload: dict[str, Any] = {}
        if label is not None:
            payload["label"] = label
        if include_ram is not None:
            payload["include_ram"] = bool(include_ram)
        if trigger is not None:
            payload["trigger"] = trigger
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/checkpoints",
            body=payload if payload else None,
            timeout=max(self.timeout, 120.0),
        )
        return CreateCheckpointResult.from_dict(data)

    def list_checkpoints(self, sandbox_id: str) -> ListCheckpointsResult:
        """GET /api/v1/sandboxes/{id}/checkpoints."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}/checkpoints")
        return ListCheckpointsResult.from_dict(data or {"sandbox_id": sandbox_id})

    def rewind_sandbox(
        self,
        sandbox_id: str,
        *,
        checkpoint_id: str | None = None,
        steps: int | None = None,
        fork_name: str | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
    ) -> RewindResult:
        """POST /api/v1/sandboxes/{id}/rewind."""
        payload: dict[str, Any] = {}
        if checkpoint_id is not None:
            payload["checkpoint_id"] = checkpoint_id
        if steps is not None:
            payload["steps"] = int(steps)
        if fork_name is not None:
            payload["fork_name"] = fork_name
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/rewind",
            body=payload if payload else None,
            timeout=max(self.timeout, 120.0),
        )
        return RewindResult.from_dict(data)

    def delete_checkpoint(self, sandbox_id: str, checkpoint_id: str) -> None:
        """DELETE /api/v1/sandboxes/{id}/checkpoints/{checkpoint_id} (204 No Content)."""
        self._request(
            "DELETE",
            f"/sandboxes/{_quote(sandbox_id)}/checkpoints/{_quote(checkpoint_id)}",
            expect_empty=True,
        )

    def list_cassettes(self) -> list[EgressCassetteSummary]:
        """GET /api/v1/cassettes."""
        data = self._request("GET", "/cassettes")
        items = data.get("cassettes", []) if isinstance(data, Mapping) else (data or [])
        return [EgressCassetteSummary.from_dict(item) for item in items]

    def create_cassette(
        self,
        *,
        name: str,
        description: str | None = None,
        domains: list[str] | None = None,
        entries: list[VcrEntry | Mapping[str, Any]] | None = None,
    ) -> EgressCassetteDetail:
        """POST /api/v1/cassettes."""
        payload: dict[str, Any] = {"name": name}
        if description is not None:
            payload["description"] = description
        if domains is not None:
            payload["domains"] = list(domains)
        if entries is not None:
            payload["entries"] = [
                e.to_dict() if isinstance(e, VcrEntry) else dict(e) for e in entries
            ]
        data = self._request("POST", "/cassettes", body=payload)
        return EgressCassetteDetail.from_dict(data)

    def get_cassette(self, cassette_id: str) -> EgressCassetteDetail:
        """GET /api/v1/cassettes/{cassette_id}."""
        data = self._request("GET", f"/cassettes/{_quote(cassette_id)}")
        return EgressCassetteDetail.from_dict(data)

    def delete_cassette(self, cassette_id: str) -> None:
        """DELETE /api/v1/cassettes/{cassette_id} (204 No Content)."""
        self._request("DELETE", f"/cassettes/{_quote(cassette_id)}", expect_empty=True)

    def flush_vcr(self, sandbox_id: str) -> FlushVcrResult:
        """POST /api/v1/sandboxes/{id}/vcr/flush."""
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/vcr/flush")
        return FlushVcrResult.from_dict(data or {"sandbox_id": sandbox_id, "cassette_id": ""})

    # ------------------------------------------------------------------
    # Custom Templates & Per-Org Warm Pools
    # ------------------------------------------------------------------

    def list_templates(self) -> ListTemplatesResult:
        """GET /api/v1/templates."""
        data = self._request("GET", "/templates")
        return ListTemplatesResult.from_dict(data or {})

    def create_template(
        self,
        *,
        name: str,
        slug: str | None = None,
        description: str | None = None,
        base_image: str | None = None,
        dockerfile: str | None = None,
        setup_script: str | None = None,
        env_vars: Mapping[str, str] | None = None,
        warm_pool_size: int | None = None,
        warm_pool_tier: str | None = None,
        build: bool | None = None,
        build_async: bool | None = None,
    ) -> TemplateRecord:
        """POST /api/v1/templates."""
        payload: dict[str, Any] = {"name": name}
        if slug is not None:
            payload["slug"] = slug
        if description is not None:
            payload["description"] = description
        if base_image is not None:
            payload["base_image"] = base_image
        if dockerfile is not None:
            payload["dockerfile"] = dockerfile
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if warm_pool_size is not None:
            payload["warm_pool_size"] = int(warm_pool_size)
        if warm_pool_tier is not None:
            payload["warm_pool_tier"] = warm_pool_tier
        if build is not None:
            payload["build"] = bool(build)
        if build_async is not None:
            payload["build_async"] = bool(build_async)
        data = self._request("POST", "/templates", body=payload, timeout=max(self.timeout, 240.0))
        raw = data.get("template") if isinstance(data, Mapping) and "template" in data else data
        return TemplateRecord.from_dict(raw or {})

    def get_template(self, id_or_slug: str) -> GetTemplateResult:
        """GET /api/v1/templates/{id}."""
        data = self._request("GET", f"/templates/{_quote(id_or_slug)}")
        return GetTemplateResult.from_dict(data or {})

    def update_template(
        self,
        id_or_slug: str,
        *,
        description: str | None = None,
        dockerfile: str | None = None,
        setup_script: str | None = None,
        env_vars: Mapping[str, str] | None = None,
        warm_pool_size: int | None = None,
        warm_pool_tier: str | None = None,
    ) -> TemplateRecord:
        """PATCH /api/v1/templates/{id}."""
        payload: dict[str, Any] = {}
        if description is not None:
            payload["description"] = description
        if dockerfile is not None:
            payload["dockerfile"] = dockerfile
        if setup_script is not None:
            payload["setup_script"] = setup_script
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if warm_pool_size is not None:
            payload["warm_pool_size"] = int(warm_pool_size)
        if warm_pool_tier is not None:
            payload["warm_pool_tier"] = warm_pool_tier
        data = self._request("PATCH", f"/templates/{_quote(id_or_slug)}", body=payload)
        raw = data.get("template") if isinstance(data, Mapping) and "template" in data else data
        return TemplateRecord.from_dict(raw or {})

    def delete_template(self, id_or_slug: str) -> dict[str, Any]:
        """DELETE /api/v1/templates/{id}."""
        return dict(self._request("DELETE", f"/templates/{_quote(id_or_slug)}") or {})

    def build_template(
        self,
        id_or_slug: str,
        *,
        build_async: bool | None = None,
    ) -> TemplateRecord:
        """POST /api/v1/templates/{id}/build."""
        payload: dict[str, Any] = {}
        if build_async is not None:
            payload["build_async"] = bool(build_async)
        data = self._request(
            "POST",
            f"/templates/{_quote(id_or_slug)}/build",
            body=payload,
            timeout=max(self.timeout, 240.0),
        )
        raw = data.get("template") if isinstance(data, Mapping) and "template" in data else data
        return TemplateRecord.from_dict(raw or {})

    # ------------------------------------------------------------------
    # One-Tap Slack Interactive Approvals
    # ------------------------------------------------------------------

    def get_slack_approvals(self) -> SlackApprovalsResult:
        """GET /api/v1/integrations/slack-approvals."""
        data = self._request("GET", "/integrations/slack-approvals")
        return SlackApprovalsResult.from_dict(data or {})

    def configure_slack_approvals(
        self,
        *,
        enabled: bool | None = None,
        channel_id: str | None = None,
        workspace_name: str | None = None,
        bot_token: str | None = None,
        signing_secret: str | None = None,
    ) -> SlackApprovalsResult:
        """PUT /api/v1/integrations/slack-approvals."""
        payload: dict[str, Any] = {}
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if channel_id is not None:
            payload["channel_id"] = channel_id
        if workspace_name is not None:
            payload["workspace_name"] = workspace_name
        if bot_token is not None:
            payload["bot_token"] = bot_token
        if signing_secret is not None:
            payload["signing_secret"] = signing_secret
        data = self._request("PUT", "/integrations/slack-approvals", body=payload)
        return SlackApprovalsResult.from_dict(data or {})

    def delete_slack_approvals(self) -> dict[str, Any]:
        """DELETE /api/v1/integrations/slack-approvals."""
        return dict(self._request("DELETE", "/integrations/slack-approvals") or {})

    def test_slack_approvals(self) -> TestSlackApprovalsResult:
        """POST /api/v1/integrations/slack-approvals/test."""
        data = self._request("POST", "/integrations/slack-approvals/test", body={})
        return TestSlackApprovalsResult.from_dict(data or {})

    # ------------------------------------------------------------------
    # Batch Evals
    # ------------------------------------------------------------------

    def list_evals(self) -> list[EvalRunRecord]:
        """GET /api/v1/evals."""
        data = self._request("GET", "/evals")
        items = data.get("evals", []) if isinstance(data, Mapping) else (data or [])
        return [EvalRunRecord.from_dict(item) for item in items if isinstance(item, Mapping)]

    def create_eval(
        self,
        *,
        name: str,
        tasks: list[EvalTaskInput | Mapping[str, Any]],
        max_concurrency: int | None = None,
        timeout_secs: int | None = None,
        template: str | None = None,
        from_snapshot: str | None = None,
        size: str | None = None,
        region: str | None = None,
        volumes: list[VolumeMountSpec | Mapping[str, Any]] | None = None,
        cassette_id: str | None = None,
        vcr_on_miss: str | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        max_llm_spend_usd: float | None = None,
        freeze_on_failure: bool | None = None,
    ) -> EvalRunRecord:
        """POST /api/v1/evals."""
        payload: dict[str, Any] = {
            "name": name,
            "tasks": [t.to_dict() if isinstance(t, EvalTaskInput) else dict(t) for t in tasks],
        }
        if max_concurrency is not None:
            payload["max_concurrency"] = int(max_concurrency)
        if timeout_secs is not None:
            payload["timeout_secs"] = int(timeout_secs)
        if template is not None:
            payload["template"] = template
        if from_snapshot is not None:
            payload["from_snapshot"] = from_snapshot
        if size is not None:
            payload["size"] = size
        if region is not None:
            payload["region"] = region
        if volumes is not None:
            payload["volumes"] = [
                v.to_dict() if isinstance(v, VolumeMountSpec) else dict(v) for v in volumes
            ]
        if cassette_id is not None:
            payload["cassette_id"] = cassette_id
        if vcr_on_miss is not None:
            payload["vcr_on_miss"] = vcr_on_miss
        pol = _policy_to_dict(network_policy)
        if pol is not None:
            payload["network_policy"] = pol
        if max_llm_spend_usd is not None:
            payload["max_llm_spend_usd"] = float(max_llm_spend_usd)
        if freeze_on_failure is not None:
            payload["freeze_on_failure"] = bool(freeze_on_failure)
        data = self._request("POST", "/evals", body=payload)
        raw = data.get("eval") if isinstance(data, Mapping) and "eval" in data else data
        return EvalRunRecord.from_dict(raw or {})

    def get_eval(self, eval_id: str) -> EvalRunRecord:
        """GET /api/v1/evals/{eval_id}."""
        data = self._request("GET", f"/evals/{_quote(eval_id)}")
        raw = data.get("eval") if isinstance(data, Mapping) and "eval" in data else data
        return EvalRunRecord.from_dict(raw or {})

    def delete_eval(self, eval_id: str) -> dict[str, Any]:
        """DELETE /api/v1/evals/{eval_id}."""
        return dict(self._request("DELETE", f"/evals/{_quote(eval_id)}") or {})

    # ------------------------------------------------------------------
    # Procedures
    # ------------------------------------------------------------------

    def list_procedures(
        self,
        *,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[ProcedureRecord]:
        """GET /api/v1/procedures."""
        query: dict[str, Any] = {}
        if status is not None:
            query["status"] = status
        if limit is not None:
            query["limit"] = int(limit)
        data = self._request("GET", "/procedures", query=query or None)
        items = data.get("procedures", []) if isinstance(data, Mapping) else (data or [])
        return [ProcedureRecord.from_dict(item) for item in items if isinstance(item, Mapping)]

    def create_procedure(
        self,
        *,
        slug: str,
        name: str,
        description: str,
        source_go: str,
        input_schema: Mapping[str, Any],
        output_schema: Mapping[str, Any],
        requested_capabilities: list[ProcedureCapability | Mapping[str, Any]] | None = None,
        fixtures: list[ProcedureFixture | Mapping[str, Any]] | None = None,
        policy: ProcedurePolicy | Mapping[str, Any] | None = None,
        authority: ProcedureAuthorityConfig | Mapping[str, Any] | None = None,
    ) -> ProcedureRevisionResult:
        """POST /api/v1/procedures."""
        payload: dict[str, Any] = {
            "slug": slug,
            "name": name,
            "description": description,
            "source_go": source_go,
            "input_schema": dict(input_schema),
            "output_schema": dict(output_schema),
        }
        if requested_capabilities is not None:
            payload["requested_capabilities"] = [
                c.to_dict() if isinstance(c, ProcedureCapability) else dict(c)
                for c in requested_capabilities
            ]
        if fixtures is not None:
            payload["fixtures"] = [
                f.to_dict() if isinstance(f, ProcedureFixture) else dict(f)
                for f in fixtures
            ]
        if policy is not None:
            payload["policy"] = (
                policy.to_dict() if isinstance(policy, ProcedurePolicy) else dict(policy)
            )
        if authority is not None:
            payload["authority"] = (
                authority.to_dict()
                if isinstance(authority, ProcedureAuthorityConfig)
                else dict(authority)
            )
        data = self._request("POST", "/procedures", body=payload)
        return ProcedureRevisionResult.from_dict(data or {})

    def get_procedure(self, procedure_id: str) -> GetProcedureResult:
        """GET /api/v1/procedures/{procedure_id}."""
        data = self._request("GET", f"/procedures/{_quote(procedure_id)}")
        return GetProcedureResult.from_dict(data or {})

    def create_procedure_revision(
        self,
        procedure_id: str,
        *,
        summary: str,
        source_go: str,
        input_schema: Mapping[str, Any] | None = None,
        output_schema: Mapping[str, Any] | None = None,
        requested_capabilities: list[ProcedureCapability | Mapping[str, Any]] | None = None,
        fixtures: list[ProcedureFixture | Mapping[str, Any]] | None = None,
        authority: ProcedureAuthorityConfig | Mapping[str, Any] | None = None,
    ) -> ProcedureRevisionResult:
        """POST /api/v1/procedures/{procedure_id}/revisions."""
        payload: dict[str, Any] = {
            "summary": summary,
            "source_go": source_go,
        }
        if input_schema is not None:
            payload["input_schema"] = dict(input_schema)
        if output_schema is not None:
            payload["output_schema"] = dict(output_schema)
        if requested_capabilities is not None:
            payload["requested_capabilities"] = [
                c.to_dict() if isinstance(c, ProcedureCapability) else dict(c)
                for c in requested_capabilities
            ]
        if fixtures is not None:
            payload["fixtures"] = [
                f.to_dict() if isinstance(f, ProcedureFixture) else dict(f)
                for f in fixtures
            ]
        if authority is not None:
            payload["authority"] = (
                authority.to_dict()
                if isinstance(authority, ProcedureAuthorityConfig)
                else dict(authority)
            )
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/revisions",
            body=payload,
        )
        return ProcedureRevisionResult.from_dict(data or {})

    def simulate_procedure(
        self,
        procedure_id: str,
        *,
        revision: int | None = None,
        run_adversarial: bool | None = None,
    ) -> SimulateProcedureResult:
        """POST /api/v1/procedures/{procedure_id}/simulate."""
        payload: dict[str, Any] = {}
        if revision is not None:
            payload["revision"] = int(revision)
        if run_adversarial is not None:
            payload["run_adversarial"] = bool(run_adversarial)
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/simulate",
            body=payload,
            timeout=max(self.timeout, 180.0),
        )
        return SimulateProcedureResult.from_dict(data or {})

    def submit_procedure_for_approval(
        self,
        procedure_id: str,
        *,
        revision: int | None = None,
    ) -> SubmitProcedureResult:
        """POST /api/v1/procedures/{procedure_id}/submit."""
        payload: dict[str, Any] = {}
        if revision is not None:
            payload["revision"] = int(revision)
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/submit",
            body=payload,
        )
        return SubmitProcedureResult.from_dict(data or {})

    def test_procedure_input(
        self,
        procedure_id: str,
        input: Mapping[str, Any],
        *,
        revision: int | None = None,
        simulate_decision: str | None = None,
        simulate_drift: bool | None = None,
        simulate_outbox_failure: bool | None = None,
        fixtures_override: list[ProcedureFixture | Mapping[str, Any]] | None = None,
        authority_grant: AuthorityFixtureGrant | Mapping[str, Any] | None = None,
    ) -> ProcedureSingleSimResult:
        """POST /api/v1/procedures/{procedure_id}/test-input."""
        payload: dict[str, Any] = {"input": dict(input)}
        if revision is not None:
            payload["revision"] = int(revision)
        if simulate_decision is not None:
            payload["simulate_decision"] = simulate_decision
        if simulate_drift is not None:
            payload["simulate_drift"] = bool(simulate_drift)
        if simulate_outbox_failure is not None:
            payload["simulate_outbox_failure"] = bool(simulate_outbox_failure)
        if fixtures_override is not None:
            payload["fixtures_override"] = [
                f.to_dict() if isinstance(f, ProcedureFixture) else dict(f)
                for f in fixtures_override
            ]
        if authority_grant is not None:
            payload["authority_grant"] = (
                authority_grant.to_dict()
                if isinstance(authority_grant, AuthorityFixtureGrant)
                else dict(authority_grant)
            )
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/test-input",
            body=payload,
            timeout=max(self.timeout, 120.0),
        )
        raw = (
            data.get("simulation_run")
            if isinstance(data, Mapping) and "simulation_run" in data
            else data
        )
        return ProcedureSingleSimResult.from_dict(raw or {})

    def save_procedure_test_case(
        self,
        procedure_id: str,
        *,
        name: str,
        input: Mapping[str, Any],
        expected_status: str,
        expected_decision: str | None = None,
        simulate_decision: str | None = None,
        simulate_drift: bool | None = None,
    ) -> SaveProcedureTestCaseResult:
        """POST /api/v1/procedures/{procedure_id}/test-cases."""
        payload: dict[str, Any] = {
            "name": name,
            "input": dict(input),
            "expected_status": expected_status,
        }
        if expected_decision is not None:
            payload["expected_decision"] = expected_decision
        if simulate_decision is not None:
            payload["simulate_decision"] = simulate_decision
        if simulate_drift is not None:
            payload["simulate_drift"] = bool(simulate_drift)
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/test-cases",
            body=payload,
        )
        return SaveProcedureTestCaseResult.from_dict(data or {})

    def approve_procedure(
        self,
        procedure_id: str,
        action: str = "approve",
        *,
        revision: int | None = None,
        note: str | None = None,
        authorized_capabilities: list[ProcedureCapability | Mapping[str, Any]] | None = None,
    ) -> ProcedureRevisionResult:
        """POST /api/v1/procedures/{procedure_id}/approve."""
        payload: dict[str, Any] = {"action": action}
        if revision is not None:
            payload["revision"] = int(revision)
        if note is not None:
            payload["note"] = note
        if authorized_capabilities is not None:
            payload["authorized_capabilities"] = [
                c.to_dict() if isinstance(c, ProcedureCapability) else dict(c)
                for c in authorized_capabilities
            ]
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/approve",
            body=payload,
        )
        return ProcedureRevisionResult.from_dict(data or {})

    def update_procedure_policy(
        self,
        procedure_id: str,
        *,
        status: str | None = None,
        auto_approve_max: int | None = _UNSET,
        policy_field: str | None = _UNSET,
        daily_value_cap: int | None = _UNSET,
        max_pending_approvals: int | None = None,
        rate_limit_per_hour: int | None = None,
        concurrency_limit: int | None = None,
        concurrency_key: str | None = _UNSET,
        max_phase_duration_secs: int | None = None,
        approval_timeout_secs: int | None = None,
        require_approval_always: bool | None = None,
        allowed_caller_key_ids: list[str] | None = None,
    ) -> ProcedureRecord:
        """PUT /api/v1/procedures/{procedure_id}/policy."""
        payload: dict[str, Any] = {}
        if status is not None:
            payload["status"] = status
        if auto_approve_max is not _UNSET:
            payload["auto_approve_max"] = int(auto_approve_max) if auto_approve_max is not None else None
        if policy_field is not _UNSET:
            payload["policy_field"] = policy_field
        if daily_value_cap is not _UNSET:
            payload["daily_value_cap"] = int(daily_value_cap) if daily_value_cap is not None else None
        if max_pending_approvals is not None:
            payload["max_pending_approvals"] = int(max_pending_approvals)
        if rate_limit_per_hour is not None:
            payload["rate_limit_per_hour"] = int(rate_limit_per_hour)
        if concurrency_limit is not None:
            payload["concurrency_limit"] = int(concurrency_limit)
        if concurrency_key is not _UNSET:
            payload["concurrency_key"] = concurrency_key
        if max_phase_duration_secs is not None:
            payload["max_phase_duration_secs"] = int(max_phase_duration_secs)
        if approval_timeout_secs is not None:
            payload["approval_timeout_secs"] = int(approval_timeout_secs)
        if require_approval_always is not None:
            payload["require_approval_always"] = bool(require_approval_always)
        if allowed_caller_key_ids is not None:
            payload["allowed_caller_key_ids"] = list(allowed_caller_key_ids)
        data = self._request(
            "PUT",
            f"/procedures/{_quote(procedure_id)}/policy",
            body=payload,
        )
        raw = data.get("procedure") if isinstance(data, Mapping) and "procedure" in data else data
        return ProcedureRecord.from_dict(raw or {})

    def invoke_procedure(
        self,
        procedure_id: str,
        input: Mapping[str, Any],
        *,
        revision: int | None = None,
        idempotency_key: str | None = None,
        grant_id: str | None = None,
    ) -> ProcedureInvocationRecord:
        """POST /api/v1/procedures/{procedure_id}/invoke."""
        payload: dict[str, Any] = {"input": dict(input)}
        if revision is not None:
            payload["revision"] = int(revision)
        if idempotency_key is not None:
            payload["idempotency_key"] = idempotency_key
        if grant_id is not None:
            payload["grant_id"] = grant_id
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/invoke",
            body=payload,
            headers=headers,
            timeout=max(self.timeout, 120.0),
        )
        raw = data.get("invocation") if isinstance(data, Mapping) and "invocation" in data else data
        return ProcedureInvocationRecord.from_dict(raw or {})

    def list_procedure_invocations(
        self,
        procedure_id: str,
        *,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[ProcedureInvocationRecord]:
        """GET /api/v1/procedures/{procedure_id}/invocations."""
        query: dict[str, Any] = {}
        if status is not None:
            query["status"] = status
        if limit is not None:
            query["limit"] = int(limit)
        data = self._request(
            "GET",
            f"/procedures/{_quote(procedure_id)}/invocations",
            query=query or None,
        )
        items = data.get("invocations", []) if isinstance(data, Mapping) else (data or [])
        return [
            ProcedureInvocationRecord.from_dict(item)
            for item in items
            if isinstance(item, Mapping)
        ]

    def get_procedure_invocation(
        self,
        procedure_id: str,
        invocation_id: str,
    ) -> ProcedureInvocationRecord:
        """GET /api/v1/procedures/{procedure_id}/invocations/{invocation_id}."""
        data = self._request(
            "GET",
            f"/procedures/{_quote(procedure_id)}/invocations/{_quote(invocation_id)}",
        )
        raw = data.get("invocation") if isinstance(data, Mapping) and "invocation" in data else data
        return ProcedureInvocationRecord.from_dict(raw or {})

    def decide_procedure_approval(
        self,
        procedure_id: str,
        invocation_id: str,
        decision: str,
        *,
        note: str | None = None,
    ) -> ProcedureInvocationRecord:
        """POST /api/v1/procedures/{procedure_id}/invocations/{invocation_id}/decide."""
        payload: dict[str, Any] = {"decision": decision}
        if note is not None:
            payload["note"] = note
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/invocations/{_quote(invocation_id)}/decide",
            body=payload,
            timeout=max(self.timeout, 120.0),
        )
        raw = data.get("invocation") if isinstance(data, Mapping) and "invocation" in data else data
        return ProcedureInvocationRecord.from_dict(raw or {})

    def act_on_procedure_invocation(
        self,
        procedure_id: str,
        invocation_id: str,
        action: str,
        *,
        note: str | None = None,
    ) -> ProcedureInvocationRecord:
        """POST /api/v1/procedures/{procedure_id}/invocations/{invocation_id}/action."""
        payload: dict[str, Any] = {"action": action}
        if note is not None:
            payload["note"] = note
        data = self._request(
            "POST",
            f"/procedures/{_quote(procedure_id)}/invocations/{_quote(invocation_id)}/action",
            body=payload,
            timeout=max(self.timeout, 120.0),
        )
        raw = data.get("invocation") if isinstance(data, Mapping) and "invocation" in data else data
        return ProcedureInvocationRecord.from_dict(raw or {})

    # ------------------------------------------------------------------
    # Event-Bound Authority
    # ------------------------------------------------------------------

    def list_authority_sources(self) -> list[AuthoritySourceView]:
        """GET /api/v1/authority/sources."""
        data = self._request("GET", "/authority/sources")
        items = data.get("sources", []) if isinstance(data, Mapping) else (data or [])
        return [
            AuthoritySourceView.from_dict(item)
            for item in items
            if isinstance(item, Mapping)
        ]

    def create_authority_source(
        self,
        *,
        slug: str,
        name: str,
        ingest_mode: str,
        allowed_procedures: list[AuthorityPinnedProcedure | Mapping[str, Any]],
        event_id_pointer: str,
        business_operation_id_pointer: str,
        description: str = "",
        authority_namespace: str | None = None,
        event_type_field: str | None = None,
        allowed_event_types: list[str] | None = None,
        facts_schema: list[AuthorityFactExtractor | Mapping[str, Any]] | None = None,
        default_ttl_secs: int | None = None,
        max_mints_per_hour: int | None = None,
        max_active_grants: int | None = None,
        signing_secret: str | None = None,
    ) -> AuthoritySourceView:
        """POST /api/v1/authority/sources."""
        payload: dict[str, Any] = {
            "slug": slug,
            "name": name,
            "description": description,
            "ingest_mode": ingest_mode,
            "allowed_procedures": [
                p.to_dict() if isinstance(p, AuthorityPinnedProcedure) else dict(p)
                for p in allowed_procedures
            ],
            "event_id_pointer": event_id_pointer,
            "business_operation_id_pointer": business_operation_id_pointer,
        }
        if authority_namespace is not None:
            payload["authority_namespace"] = authority_namespace
        if event_type_field is not None:
            payload["event_type_field"] = event_type_field
        if allowed_event_types is not None:
            payload["allowed_event_types"] = list(allowed_event_types)
        if facts_schema is not None:
            payload["facts_schema"] = [
                f.to_dict() if isinstance(f, AuthorityFactExtractor) else dict(f)
                for f in facts_schema
            ]
        if default_ttl_secs is not None:
            payload["default_ttl_secs"] = int(default_ttl_secs)
        if max_mints_per_hour is not None:
            payload["max_mints_per_hour"] = int(max_mints_per_hour)
        if max_active_grants is not None:
            payload["max_active_grants"] = int(max_active_grants)
        if signing_secret is not None:
            payload["signing_secret"] = signing_secret
        data = self._request("POST", "/authority/sources", body=payload)
        raw = data.get("source") if isinstance(data, Mapping) and "source" in data else data
        return AuthoritySourceView.from_dict(raw or {})

    def get_authority_source(self, source_id: str) -> GetAuthoritySourceResult:
        """GET /api/v1/authority/sources/{source_id}."""
        data = self._request("GET", f"/authority/sources/{_quote(source_id)}")
        return GetAuthoritySourceResult.from_dict(data or {})

    def update_authority_source(
        self,
        source_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        status: str | None = None,
        allowed_procedures: list[AuthorityPinnedProcedure | Mapping[str, Any]] | None = None,
        event_type_field: str | None = _UNSET,
        allowed_event_types: list[str] | None = None,
        event_id_pointer: str | None = None,
        business_operation_id_pointer: str | None = None,
        facts_schema: list[AuthorityFactExtractor | Mapping[str, Any]] | None = None,
        default_ttl_secs: int | None = None,
        max_mints_per_hour: int | None = None,
        max_active_grants: int | None = None,
    ) -> AuthoritySourceView:
        """PUT /api/v1/authority/sources/{source_id}."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if description is not None:
            payload["description"] = description
        if status is not None:
            payload["status"] = status
        if allowed_procedures is not None:
            payload["allowed_procedures"] = [
                p.to_dict() if isinstance(p, AuthorityPinnedProcedure) else dict(p)
                for p in allowed_procedures
            ]
        if event_type_field is not _UNSET:
            payload["event_type_field"] = event_type_field
        if allowed_event_types is not None:
            payload["allowed_event_types"] = list(allowed_event_types)
        if event_id_pointer is not None:
            payload["event_id_pointer"] = event_id_pointer
        if business_operation_id_pointer is not None:
            payload["business_operation_id_pointer"] = business_operation_id_pointer
        if facts_schema is not None:
            payload["facts_schema"] = [
                f.to_dict() if isinstance(f, AuthorityFactExtractor) else dict(f)
                for f in facts_schema
            ]
        if default_ttl_secs is not None:
            payload["default_ttl_secs"] = int(default_ttl_secs)
        if max_mints_per_hour is not None:
            payload["max_mints_per_hour"] = int(max_mints_per_hour)
        if max_active_grants is not None:
            payload["max_active_grants"] = int(max_active_grants)
        data = self._request("PUT", f"/authority/sources/{_quote(source_id)}", body=payload)
        raw = data.get("source") if isinstance(data, Mapping) and "source" in data else data
        return AuthoritySourceView.from_dict(raw or {})

    def rotate_authority_source_secret(
        self,
        source_id: str,
        *,
        signing_secret: str | None = None,
        grace_period_secs: int | None = None,
    ) -> AuthoritySourceView:
        """POST /api/v1/authority/sources/{source_id}/rotate-secret."""
        payload: dict[str, Any] = {}
        if signing_secret is not None:
            payload["signing_secret"] = signing_secret
        if grace_period_secs is not None:
            payload["grace_period_secs"] = int(grace_period_secs)
        data = self._request(
            "POST",
            f"/authority/sources/{_quote(source_id)}/rotate-secret",
            body=payload,
        )
        raw = data.get("source") if isinstance(data, Mapping) and "source" in data else data
        return AuthoritySourceView.from_dict(raw or {})

    def test_authority_source_extract(
        self,
        source_id: str,
        payload: Mapping[str, Any],
        *,
        webhook_id: str | None = None,
    ) -> TestAuthorityExtractResult:
        """POST /api/v1/authority/sources/{source_id}/test-extract."""
        body: dict[str, Any] = {"payload": dict(payload)}
        if webhook_id is not None:
            body["webhook_id"] = webhook_id
        data = self._request(
            "POST",
            f"/authority/sources/{_quote(source_id)}/test-extract",
            body=body,
        )
        return TestAuthorityExtractResult.from_dict(data or {})

    def mint_authority_event(
        self,
        source_id: str,
        payload: Mapping[str, Any],
    ) -> MintAuthorityEventResult:
        """POST /api/v1/authority/sources/{source_id}/events."""
        data = self._request(
            "POST",
            f"/authority/sources/{_quote(source_id)}/events",
            body={"payload": dict(payload)},
        )
        return MintAuthorityEventResult.from_dict(data or {})

    def list_authority_grants(
        self,
        *,
        source_id: str | None = None,
        procedure_id: str | None = None,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[AuthorityGrantView]:
        """GET /api/v1/authority/grants."""
        query: dict[str, Any] = {}
        if source_id is not None:
            query["source_id"] = source_id
        if procedure_id is not None:
            query["procedure_id"] = procedure_id
        if status is not None:
            query["status"] = status
        if limit is not None:
            query["limit"] = int(limit)
        data = self._request("GET", "/authority/grants", query=query or None)
        items = data.get("grants", []) if isinstance(data, Mapping) else (data or [])
        return [
            AuthorityGrantView.from_dict(item)
            for item in items
            if isinstance(item, Mapping)
        ]

    def get_authority_grant(self, grant_id: str) -> GetAuthorityGrantResult:
        """GET /api/v1/authority/grants/{grant_id}."""
        data = self._request("GET", f"/authority/grants/{_quote(grant_id)}")
        return GetAuthorityGrantResult.from_dict(data or {})

    def revoke_authority_grant(
        self,
        grant_id: str,
        *,
        reason: str | None = None,
    ) -> RevokeAuthorityGrantResult:
        """POST /api/v1/authority/grants/{grant_id}/revoke."""
        payload: dict[str, Any] = {}
        if reason is not None:
            payload["reason"] = reason
        data = self._request(
            "POST",
            f"/authority/grants/{_quote(grant_id)}/revoke",
            body=payload,
        )
        return RevokeAuthorityGrantResult.from_dict(data or {})

    def reconcile_authority_grant(
        self,
        grant_id: str,
        action: str,
        *,
        note: str,
    ) -> ReconcileAuthorityGrantResult:
        """POST /api/v1/authority/grants/{grant_id}/reconcile."""
        data = self._request(
            "POST",
            f"/authority/grants/{_quote(grant_id)}/reconcile",
            body={"action": action, "note": note},
        )
        return ReconcileAuthorityGrantResult.from_dict(data or {})
