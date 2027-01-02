"""Zero-dependency stdlib urllib client for the ring0.run Control Plane API (/api/v1)."""

from __future__ import annotations

import base64
import datetime
import email.utils
import http.client
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Literal, Mapping, Sequence, overload

from .models import (
    Alarm,
    AlarmChannels,
    AlarmChannelTestResult,
    AlarmCondition,
    AlarmEmailConfig,
    AlarmEvent,
    AlarmInstance,
    AlarmMutationResult,
    AlarmTarget,
    AlarmWarning,
    ApiKeyRotatedView,
    ApiKeySelfView,
    ApiKeyUsageView,
    ApiKeyView,
    ApprovalLease,
    AuditLogRecord,
    AuthorityFactExtractor,
    AuthorityFixtureGrant,
    AuthorityGrantView,
    AuthorityPinnedProcedure,
    AuthoritySourceView,
    BalanceSummary,
    BillingPlansResult,
    BillingSessionUrlResult,
    BillingUsageGroupRow,
    BillingUsageReport,
    BrowserStartResult,
    BudgetRule,
    CancelRaceResult,
    ConsoleOverview,
    CreateCheckpointResult,
    CredentialPackDiscoveryItem,
    CredentialPacksDiscoveryResponse,
    DebugArtifact,
    DebugForkResult,
    DebugGhaJobResult,
    DesktopInputResult,
    DesktopRecordResult,
    DesktopStartResult,
    DesktopStopResult,
    DisconnectVlanTailscaleResult,
    DlpStatus,
    DocsAskResult,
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
    KeepAwakeLease,
    ListCheckpointsResult,
    ListTemplatesResult,
    MintAuthorityEventResult,
    MintSandboxOidcTokenResult,
    NamedSandboxResult,
    NetworkPolicy,
    NetworkPolicyObservationResult,
    NetworkPolicyResult,
    NodeInfo,
    OAuthGrantView,
    OidcJwksResult,
    OidcTokenExchangeResult,
    OidcTrustBinding,
    OfficialTemplateView,
    OrgSummaryView,
    OtelExporterConfig,
    OtelTestResult,
    PendingApproval,
    PreviewPortPolicyInput,
    PreviewPortsResult,
    PreviewTokenResult,
    DeletePreviewPortResult,
    SetPreviewPortsResult,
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
    RightSizingAdvice,
    RunOutputResult,
    RunStatus,
    Sandbox,
    SandboxMetricsResult,
    SandboxSecretAttachSpec,
    SandboxTimelineResult,
    SandboxUsageDetail,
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
    TestUpstreamProxyResult,
    UpstreamProxyConfig,
    UserPasskey,
    VcrEntry,
    VerifyReceiptResult,
    VlanServiceGrant,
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
        should_retry: bool | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body
        self.method = method
        self.path = path
        self.retry_after_secs = retry_after_secs
        self.should_retry = should_retry
        self.request_id = request_id


_RETRYABLE_SERVER_STATUS = frozenset({502, 503, 504})
_NON_RETRYABLE_ERROR_CODES = frozenset({"vault_revocation_pending"})
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_DEFAULT_MAX_RETRY_DELAY_SECS = 60.0
_NUMERIC_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16


def parse_traceparent(raw: str) -> dict[str, str] | None:
    """Parse a strict W3C Trace Context traceparent header (00-<32hex>-<16hex>-<2hex>)."""
    if not isinstance(raw, str):
        return None
    m = _TRACEPARENT_RE.match(raw.strip())
    if not m:
        return None
    trace_id, span_id, trace_flags = m.group(1), m.group(2), m.group(3)
    if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
        return None
    return {
        "version": "00",
        "trace_id": trace_id,
        "span_id": span_id,
        "trace_flags": trace_flags,
    }


def is_valid_traceparent(raw: str) -> bool:
    """Return True when raw is a valid W3C traceparent header."""
    return parse_traceparent(raw) is not None


def format_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    """Format a canonical W3C traceparent header string."""
    return f"00-{trace_id}-{span_id}-{'01' if sampled else '00'}"


def generate_traceparent(parent_traceparent: str | None = None) -> dict[str, str | None]:
    """Generate a W3C traceparent header, optionally inheriting trace_id from a parent."""
    parent = parse_traceparent(parent_traceparent) if parent_traceparent else None
    trace_id = parent["trace_id"] if parent else secrets.token_hex(16)
    if trace_id == _ZERO_TRACE_ID:
        trace_id = "0" * 31 + "1"
    span_id = secrets.token_hex(8)
    if span_id == _ZERO_SPAN_ID:
        span_id = "0" * 15 + "1"
    trace_flags = parent["trace_flags"] if parent else "01"
    return {
        "traceparent": f"00-{trace_id}-{span_id}-{trace_flags}",
        "trace_id": trace_id,
        "span_id": span_id,
        "parent_span_id": parent["span_id"] if parent else None,
    }


def _extract_sandbox_id_from_path(path: str) -> str | None:
    m = re.match(r"^/sandboxes/([^/?#]+)", path)
    if not m:
        return None
    seg = urllib.parse.unquote(m.group(1))
    return None if seg == "named" else seg


def _extract_sandbox_id_from_body(data: Any) -> str | None:
    if not isinstance(data, Mapping):
        return None
    sbx_id = data.get("id")
    if isinstance(sbx_id, str) and sbx_id.startswith("sbx-"):
        return sbx_id
    nested = data.get("sandbox")
    if isinstance(nested, Mapping) and isinstance(nested.get("id"), str) and nested["id"]:
        return str(nested["id"])
    return None


def _parse_should_retry_header(value: str | None) -> bool | None:
    if not value:
        return None
    trimmed = value.strip().lower()
    if trimmed == "true":
        return True
    if trimmed == "false":
        return False
    return None


def _parse_request_id_header(headers: Any) -> str | None:
    if not headers:
        return None
    raw = (
        headers.get("X-Request-Id")
        or headers.get("x-request-id")
        or headers.get("Request-Id")
        or headers.get("request-id")
    )
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    return trimmed or None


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


def _validate_snapshot_id(snapshot_id: str, name: str = "snapshot_id") -> str:
    """Validate a snapshot ID (allowing slash-delimited dataset paths, blocking traversal/injection)."""
    if not isinstance(snapshot_id, str):
        raise Ring0Error(f"Invalid {name}: expected string", code="invalid_argument")
    if not snapshot_id or snapshot_id.strip() != snapshot_id:
        raise Ring0Error(
            f"Invalid {name}: must not be empty or have surrounding whitespace",
            code="invalid_argument",
        )
    if (
        snapshot_id.startswith("/")
        or snapshot_id.endswith("/")
        or "\\" in snapshot_id
        or "?" in snapshot_id
        or "#" in snapshot_id
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in snapshot_id)
        or _ENCODED_TRAVERSAL_RE.search(snapshot_id)
    ):
        raise Ring0Error(
            f"Invalid {name}: contains disallowed separator, whitespace, control, or encoded traversal characters",
            code="invalid_argument",
        )
    for part in snapshot_id.split("/"):
        if not part or part in (".", ".."):
            raise Ring0Error(
                f"Invalid {name}: path traversal or empty segments are not allowed",
                code="invalid_argument",
            )
    return snapshot_id


def _quote_snapshot_id(snapshot_id: str, name: str = "snapshot_id") -> str:
    return urllib.parse.quote(_validate_snapshot_id(snapshot_id, name), safe="")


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
_LOGGER = logging.getLogger(__name__)


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_local_or_ip_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


_PREVIEW_SANDBOX_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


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
        otel_enabled: bool = False,
        traceparent: str | Callable[[], str | None] | None = None,
        tracer: Any = None,
    ) -> None:
        self.api_url = _normalize_api_base(api_url or os.environ.get("RING0_API_URL", DEFAULT_API_URL))
        self.edge_url = _normalize_edge_base(edge_url or os.environ.get("RING0_EDGE_URL", DEFAULT_EDGE_URL))
        self.api_key = api_key if api_key is not None else os.environ.get("RING0_API_KEY", "")
        if self.api_key:
            self._assert_secure_transport("API key")
        self.timeout = timeout
        self.retry_attempts = max(1, int(retry_attempts))
        self.retry_base_secs = max(0.001, float(retry_base_secs))
        self.max_retry_delay_secs = max(0.0, float(max_retry_delay_secs))
        self.otel_enabled = bool(otel_enabled)
        self._traceparent = traceparent
        self._tracer = tracer

    def _assert_secure_transport(self, credential_kind: str = "credentials") -> None:
        parsed_api = urllib.parse.urlparse(self.api_url)
        if parsed_api.scheme != "https" and not (
            parsed_api.scheme == "http" and _is_loopback_host(parsed_api.hostname)
        ):
            raise Ring0Error(
                f"Refusing to send {credential_kind} over non-loopback plaintext HTTP URL: {self.api_url}",
                code="insecure_api_url",
            )

    def preview_url(self, sandbox_id: str, port: int, subpath: str = "") -> str:
        """Build the Wake-on-HTTP/WebSocket preview URL for a sandbox port."""
        valid_sandbox_id = _validate_path_segment(sandbox_id, "sandbox_id")
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            raise Ring0Error(f"invalid port: {port}", code="invalid_argument")
        suffix = ""
        if subpath:
            suffix = subpath if subpath.startswith("/") else f"/{subpath}"
        parsed = urllib.parse.urlparse(self.edge_url)
        host = parsed.hostname
        if parsed.scheme and host and not _is_local_or_ip_host(host):
            if not _PREVIEW_SANDBOX_LABEL_RE.match(valid_sandbox_id) or len(f"{valid_sandbox_id}-{port}") > 63:
                raise Ring0Error(
                    f"Invalid sandbox_id for preview subdomain: {sandbox_id!r}",
                    code="invalid_argument",
                )
            authority = f"{host}:{parsed.port}" if parsed.port is not None else host
            return f"{parsed.scheme}://{valid_sandbox_id}-{port}.{authority}{suffix}"
        safe_sandbox_id = urllib.parse.quote(valid_sandbox_id, safe="")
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
        require_secure_transport: bool = False,
        raw_bytes: bool = False,
        expect_empty: bool = False,
        timeout: float | None = None,
        retry: bool | None = None,
    ) -> Any:
        url = f"{self.api_url}/api/v1{path}"
        if query:
            pairs: list[tuple[str, str]] = []
            for k, v in query.items():
                if v is None:
                    continue
                if isinstance(v, (list, tuple)):
                    for item in v:
                        if item is not None:
                            pairs.append((k, "true" if item is True else ("false" if item is False else str(item))))
                elif isinstance(v, bool):
                    pairs.append((k, "true" if v else "false"))
                else:
                    pairs.append((k, str(v)))
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"

        req_headers: dict[str, str] = {}
        if headers:
            req_headers.update(headers)
        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers["User-Agent"] = "ring0-sdk-python/0.13.0"  # x-release-please-version
        if auth and self.api_key:
            req_headers["Authorization"] = f"Bearer {self.api_key}"
        if require_secure_transport or any(k.lower() == "authorization" for k in req_headers):
            self._assert_secure_transport("OIDC token" if require_secure_transport else "credentials")

        explicit_tp_key = next((k for k in req_headers if k.lower() == "traceparent"), None)
        raw_explicit_tp = req_headers[explicit_tp_key] if explicit_tp_key else None
        configured_tp: Any = None
        if callable(self._traceparent):
            try:
                configured_tp = self._traceparent()
            except Exception as trace_exc:
                _LOGGER.debug("Ignoring traceparent callback error: %s", trace_exc)
        else:
            configured_tp = self._traceparent
        candidate_tp = raw_explicit_tp if raw_explicit_tp is not None else configured_tp
        valid_parent_tp = (
            candidate_tp.strip()
            if isinstance(candidate_tp, str) and is_valid_traceparent(candidate_tp)
            else None
        )
        tracing_active = self.otel_enabled or self._tracer is not None or valid_parent_tp is not None

        span_name = f"ring0.{method.upper()} {path}"
        span_start_ms = int(time.time() * 1000)
        span_attrs: dict[str, Any] = {
            "http.request.method": method.upper(),
            "url.path": path,
        }
        path_sbx_id = _extract_sandbox_id_from_path(path)
        if path_sbx_id:
            span_attrs["ring0.sandbox_id"] = path_sbx_id

        otel_span: Any = None
        active_trace_id = ""
        active_span_id = ""
        active_parent_span_id: str | None = None
        active_traceparent: str | None = None

        if tracing_active:
            if self._tracer is not None and hasattr(self._tracer, "start_span"):
                try:
                    otel_span = self._tracer.start_span(span_name, attributes=dict(span_attrs))
                except TypeError:
                    try:
                        otel_span = self._tracer.start_span(span_name)
                    except Exception as trace_exc:
                        _LOGGER.debug("Ignoring tracer.start_span error: %s", trace_exc)
                        otel_span = None
                except Exception as trace_exc:
                    _LOGGER.debug("Ignoring tracer.start_span error: %s", trace_exc)
                    otel_span = None
            span_ctx = None
            if otel_span is not None and hasattr(otel_span, "get_span_context"):
                try:
                    span_ctx = otel_span.get_span_context()
                except Exception as trace_exc:
                    _LOGGER.debug("Ignoring otel_span.get_span_context error: %s", trace_exc)
                    span_ctx = None
            if span_ctx is not None and getattr(span_ctx, "trace_id", 0) and getattr(span_ctx, "span_id", 0):
                raw_tid = span_ctx.trace_id
                raw_sid = span_ctx.span_id
                tid_hex = f"{raw_tid:032x}" if isinstance(raw_tid, int) else str(raw_tid)
                sid_hex = f"{raw_sid:016x}" if isinstance(raw_sid, int) else str(raw_sid)
                sampled = bool(getattr(span_ctx, "trace_flags", 1))
                cand = format_traceparent(tid_hex, sid_hex, sampled)
                if is_valid_traceparent(cand):
                    active_trace_id = tid_hex
                    active_span_id = sid_hex
                    parsed_parent = parse_traceparent(valid_parent_tp) if valid_parent_tp else None
                    active_parent_span_id = parsed_parent["span_id"] if parsed_parent else None
                    active_traceparent = cand
            if active_traceparent is None:
                if (raw_explicit_tp and valid_parent_tp) or (
                    valid_parent_tp and not self.otel_enabled and self._tracer is None
                ):
                    parsed = parse_traceparent(valid_parent_tp)
                    assert parsed is not None
                    active_trace_id = parsed["trace_id"]
                    active_span_id = parsed["span_id"]
                    active_traceparent = valid_parent_tp
                else:
                    gen = generate_traceparent(valid_parent_tp)
                    active_trace_id = str(gen["trace_id"])
                    active_span_id = str(gen["span_id"])
                    active_parent_span_id = gen["parent_span_id"]
                    active_traceparent = str(gen["traceparent"])
            if explicit_tp_key is None and active_traceparent:
                req_headers["traceparent"] = active_traceparent

        span_finished = False

        def _finish_span(
            span_status: str,
            http_status: int | None = None,
            result_data: Any = None,
            err_msg: str | None = None,
        ) -> None:
            nonlocal span_finished
            if not tracing_active or span_finished:
                return
            span_finished = True
            if http_status is not None and http_status > 0:
                span_attrs["http.response.status_code"] = http_status
                if otel_span is not None and hasattr(otel_span, "set_attribute"):
                    try:
                        otel_span.set_attribute("http.response.status_code", http_status)
                    except Exception as trace_exc:
                        _LOGGER.debug("Ignoring otel_span.set_attribute error: %s", trace_exc)
            body_sbx = _extract_sandbox_id_from_body(result_data)
            if body_sbx and "ring0.sandbox_id" not in span_attrs:
                span_attrs["ring0.sandbox_id"] = body_sbx
                if otel_span is not None and hasattr(otel_span, "set_attribute"):
                    try:
                        otel_span.set_attribute("ring0.sandbox_id", body_sbx)
                    except Exception as trace_exc:
                        _LOGGER.debug("Ignoring otel_span.set_attribute error: %s", trace_exc)
            if otel_span is not None and hasattr(otel_span, "end"):
                try:
                    otel_span.end()
                except Exception as trace_exc:
                    _LOGGER.debug("Ignoring otel_span.end error: %s", trace_exc)
            if active_traceparent:
                record: dict[str, Any] = {
                    "name": span_name,
                    "trace_id": active_trace_id,
                    "span_id": active_span_id,
                    "parent_span_id": active_parent_span_id,
                    "traceparent": active_traceparent,
                    "start_time_ms": span_start_ms,
                    "end_time_ms": int(time.time() * 1000),
                    "attributes": dict(span_attrs),
                    "status": span_status,
                    "error": err_msg,
                }
                if callable(self._tracer):
                    try:
                        self._tracer(record)
                    except Exception as trace_exc:
                        _LOGGER.debug("Ignoring tracer callback error: %s", trace_exc)
                elif self._tracer is not None and hasattr(self._tracer, "on_span"):
                    try:
                        self._tracer.on_span(record)
                    except Exception as trace_exc:
                        _LOGGER.debug("Ignoring tracer.on_span error: %s", trace_exc)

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
        resp_request_id: str | None = None
        try:
            for attempt in range(self.retry_attempts):
                req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
                try:
                    with _NO_REDIRECT_OPENER.open(req, timeout=eff_timeout) as resp:
                        status = resp.status
                        resp_request_id = _parse_request_id_header(getattr(resp, "headers", None))
                        payload = resp.read()
                    break
                except urllib.error.HTTPError as exc:
                    raw_should_retry = exc.headers.get("Should-Retry") if exc.headers else None
                    raw_retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    err_request_id = _parse_request_id_header(exc.headers)
                    raw_err = ""
                    try:
                        with exc:
                            if exc.fp:
                                raw_err = exc.read().decode("utf-8", errors="replace")
                    except http.client.IncompleteRead as read_exc:
                        partial = read_exc.partial
                        if isinstance(partial, (bytes, bytearray)):
                            raw_err = bytes(partial).decode("utf-8", errors="replace")
                    except (OSError, http.client.HTTPException):
                        raw_err = ""
                    parsed: Any = None
                    try:
                        parsed = json.loads(raw_err) if raw_err else None
                    except json.JSONDecodeError:
                        parsed = None
                    should_retry = _parse_should_retry_header(raw_should_retry)
                    retry_after_secs = _parse_retry_after_header(raw_retry_after)
                    if retry_after_secs is None:
                        retry_after_secs = _parse_retry_after_body(parsed)

                    code = (
                        str(parsed["error"])
                        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str)
                        else f"http_{exc.code}"
                    )

                    if (
                        should_retry is not False
                        and code not in _NON_RETRYABLE_ERROR_CODES
                        and attempt + 1 < self.retry_attempts
                    ):
                        if exc.code == 429 and (
                            retry_after_secs is not None or should_retry is True
                        ):
                            delay_secs = (
                                min(max(0.0, retry_after_secs), self.max_retry_delay_secs)
                                if retry_after_secs is not None
                                else min(self.retry_base_secs * (2 ** attempt), 10.0)
                            )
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
                        should_retry=should_retry,
                        request_id=err_request_id,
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
                _finish_span("ok", status)
                return None
            if raw_bytes:
                _finish_span("ok", status)
                return payload
            if not payload:
                _finish_span("ok", status)
                return None
            try:
                decoded = json.loads(payload.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise Ring0Error(
                    f"Failed to decode JSON response for {method} {path}",
                    status=status,
                    code="invalid_json",
                    body=payload.decode("utf-8", errors="replace"),
                    method=method,
                    path=path,
                    request_id=resp_request_id,
                ) from exc
            _finish_span("ok", status, decoded)
            return decoded
        except Exception as exc:
            err_status = exc.status if isinstance(exc, Ring0Error) else status
            if otel_span is not None and hasattr(otel_span, "record_exception"):
                try:
                    otel_span.record_exception(exc)
                except Exception as trace_exc:
                    _LOGGER.debug("Ignoring otel_span.record_exception error: %s", trace_exc)
            _finish_span("error", err_status, None, str(exc))
            raise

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

    def get_billing_usage(
        self,
        *,
        from_at: str | int | None = None,
        to_at: str | int | None = None,
        group_by: str | None = None,
        label: str | list[str] | tuple[str, ...] | None = None,
        labels: Mapping[str, str] | None = None,
        label_key: str | None = None,
        label_value: str | None = None,
        sandbox_id: str | None = None,
        include_deleted: bool | None = None,
        limit: int | None = None,
    ) -> BillingUsageReport:
        """GET /api/v1/billing/usage."""
        query: dict[str, Any] = {}
        if from_at is not None:
            query["from"] = str(from_at)
        if to_at is not None:
            query["to"] = str(to_at)
        if group_by is not None:
            query["group_by"] = group_by
        label_filters: list[str] = []
        if label is not None:
            if isinstance(label, str):
                label_filters.append(label)
            else:
                label_filters.extend(str(item) for item in label)
        if labels is not None:
            for k, v in labels.items():
                label_filters.append(f"{k}:{v}")
        if label_filters:
            query["label"] = label_filters
        if label_key is not None:
            query["label_key"] = label_key
        if label_value is not None:
            query["label_value"] = label_value
        if sandbox_id is not None:
            query["sandbox_id"] = sandbox_id
        if include_deleted is not None:
            query["include_deleted"] = include_deleted
        if limit is not None:
            query["limit"] = int(limit)
        data = self._request("GET", "/billing/usage", query=query or None)
        return BillingUsageReport.from_dict(data)

    def get_sandbox_usage(self, sandbox_id: str) -> SandboxUsageDetail:
        """GET /api/v1/billing/usage/sandboxes/{id}."""
        data = self._request("GET", f"/billing/usage/sandboxes/{_quote(sandbox_id)}")
        return SandboxUsageDetail.from_dict(data)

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
        pre_hibernate_grace_secs: int | None = None,
        pre_delete_grace_secs: int | None = None,
        env_vars: Mapping[str, str] | None = None,
        secrets: list[str | SandboxSecretAttachSpec | Mapping[str, Any]] | None = None,
        credential_packs: Sequence[str] | None = None,
        secret_files: list[Mapping[str, Any]] | None = None,
        setup_script: str | None = None,
        ssh_authorized_keys: list[str] | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        max_llm_spend_usd: float | None = None,
        max_compute_cost_usd: float | None = None,
        compute_cost_action: str | None = None,
        vlan: str | None = None,
        volumes: list[VolumeMountSpec | Mapping[str, Any]] | None = None,
        rewind_buffer_size: int | None = None,
        auto_checkpoint_on_exec: bool | None = None,
        ephemeral: bool | None = None,
        external_id: str | None = None,
        on_conflict: str | None = None,
        ttl_warning_secs: int | None = None,
        sleep_ttl_secs: int | None = None,
        labels: Mapping[str, str] | None = None,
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
        if pre_hibernate_grace_secs is not None:
            payload["pre_hibernate_grace_secs"] = int(pre_hibernate_grace_secs)
        if pre_delete_grace_secs is not None:
            payload["pre_delete_grace_secs"] = int(pre_delete_grace_secs)
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if secrets is not None:
            payload["secrets"] = [
                s
                if isinstance(s, str)
                else s.to_dict()
                if isinstance(s, SandboxSecretAttachSpec)
                else dict(s)
                for s in secrets
            ]
        if credential_packs is not None:
            payload["credential_packs"] = [str(p) for p in credential_packs]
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
        if max_compute_cost_usd is not None:
            payload["max_compute_cost_usd"] = float(max_compute_cost_usd)
        if compute_cost_action is not None:
            payload["compute_cost_action"] = str(compute_cost_action)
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
        if ephemeral is not None:
            payload["ephemeral"] = bool(ephemeral)
        if external_id is not None:
            payload["external_id"] = external_id
        if on_conflict is not None:
            payload["on_conflict"] = on_conflict
        if ttl_warning_secs is not None:
            payload["ttl_warning_secs"] = int(ttl_warning_secs)
        if sleep_ttl_secs is not None:
            payload["sleep_ttl_secs"] = int(sleep_ttl_secs)
        if labels is not None:
            payload["labels"] = {str(k): str(v) for k, v in labels.items()}
        effective_key = idempotency_key or str(uuid.uuid4())
        headers = {"Idempotency-Key": effective_key}
        data = self._request("POST", "/sandboxes", body=payload, headers=headers)
        return Sandbox.from_dict(data)

    def get_or_create_sandbox(
        self,
        name: str,
        *,
        auto_wake: bool = True,
        display_name: str | None = None,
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
        pre_hibernate_grace_secs: int | None = None,
        pre_delete_grace_secs: int | None = None,
        ttl_warning_secs: int | None = None,
        sleep_ttl_secs: int | None = None,
        env_vars: Mapping[str, str] | None = None,
        secrets: Sequence[str | SandboxSecretAttachSpec | Mapping[str, Any]] | None = None,
        credential_packs: Sequence[str] | None = None,
        secret_files: list[Mapping[str, Any]] | None = None,
        setup_script: str | None = None,
        ssh_authorized_keys: list[str] | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        max_llm_spend_usd: float | None = None,
        max_compute_cost_usd: float | None = None,
        compute_cost_action: str | None = None,
        vlan: str | None = None,
        volumes: list[VolumeMountSpec | Mapping[str, Any]] | None = None,
        rewind_buffer_size: int | None = None,
        auto_checkpoint_on_exec: bool | None = None,
        ephemeral: bool | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> NamedSandboxResult:
        """PUT /api/v1/sandboxes/named/{name}."""
        payload: dict[str, Any] = {"auto_wake": bool(auto_wake)}
        if display_name is not None:
            payload["name"] = display_name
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
        if pre_hibernate_grace_secs is not None:
            payload["pre_hibernate_grace_secs"] = int(pre_hibernate_grace_secs)
        if pre_delete_grace_secs is not None:
            payload["pre_delete_grace_secs"] = int(pre_delete_grace_secs)
        if ttl_warning_secs is not None:
            payload["ttl_warning_secs"] = int(ttl_warning_secs)
        if sleep_ttl_secs is not None:
            payload["sleep_ttl_secs"] = int(sleep_ttl_secs)
        if env_vars is not None:
            payload["env_vars"] = dict(env_vars)
        if secrets is not None:
            payload["secrets"] = [
                s
                if isinstance(s, str)
                else s.to_dict()
                if isinstance(s, SandboxSecretAttachSpec)
                else dict(s)
                for s in secrets
            ]
        if credential_packs is not None:
            payload["credential_packs"] = [str(p) for p in credential_packs]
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
        if max_compute_cost_usd is not None:
            payload["max_compute_cost_usd"] = float(max_compute_cost_usd)
        if compute_cost_action is not None:
            payload["compute_cost_action"] = str(compute_cost_action)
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
        if ephemeral is not None:
            payload["ephemeral"] = bool(ephemeral)
        if labels is not None:
            payload["labels"] = {str(k): str(v) for k, v in labels.items()}
        data = self._request("PUT", f"/sandboxes/named/{_quote(name, 'name')}", body=payload)
        return NamedSandboxResult.from_dict(data or {})

    def get_named_sandbox(self, name: str) -> Sandbox:
        """GET /api/v1/sandboxes/named/{name}."""
        data = self._request("GET", f"/sandboxes/named/{_quote(name, 'name')}")
        return Sandbox.from_dict(data)

    def list_sandboxes(
        self,
        *,
        state: str | None = None,
        size: str | None = None,
        name: str | None = None,
        label: str | list[str] | tuple[str, ...] | None = None,
        labels: Mapping[str, str] | None = None,
        label_key: str | None = None,
        label_value: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> list[Sandbox]:
        """GET /api/v1/sandboxes with optional state/size/name/label filters and pagination."""
        query: dict[str, Any] = {}
        if state is not None:
            query["state"] = state
        if size is not None:
            query["size"] = size
        if name is not None:
            query["name"] = name
        label_filters: list[str] = []
        if label is not None:
            if isinstance(label, str):
                label_filters.append(label)
            else:
                label_filters.extend(str(item) for item in label)
        if labels is not None:
            for k, v in labels.items():
                label_filters.append(f"{k}:{v}")
        if label_filters:
            query["label"] = label_filters
        if label_key is not None:
            query["label_key"] = label_key
        if label_value is not None:
            query["label_value"] = label_value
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
        max_compute_cost_usd: Any = _UNSET,
        compute_cost_action: str | None = None,
        pre_hibernate_grace_secs: int | None = None,
        pre_delete_grace_secs: int | None = None,
        ttl_warning_secs: int | None = None,
        sleep_ttl_secs: int | None = None,
        labels: Mapping[str, str] | None = None,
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
        if max_compute_cost_usd is not _UNSET:
            payload["max_compute_cost_usd"] = (
                None if max_compute_cost_usd is None else float(max_compute_cost_usd)
            )
        if compute_cost_action is not None:
            payload["compute_cost_action"] = str(compute_cost_action)
        if pre_hibernate_grace_secs is not None:
            payload["pre_hibernate_grace_secs"] = int(pre_hibernate_grace_secs)
        if pre_delete_grace_secs is not None:
            payload["pre_delete_grace_secs"] = int(pre_delete_grace_secs)
        if ttl_warning_secs is not None:
            payload["ttl_warning_secs"] = int(ttl_warning_secs)
        if sleep_ttl_secs is not None:
            payload["sleep_ttl_secs"] = int(sleep_ttl_secs)
        if labels is not None:
            payload["labels"] = {str(k): str(v) for k, v in labels.items()}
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
        sleep_ttl_secs: int | None = None,
    ) -> HibernateResult:
        """POST /api/v1/sandboxes/{id}/hibernate."""
        payload: dict[str, Any] = {}
        offload = archive if archive is not None else upload_to_r2
        if offload is not None:
            payload["upload_to_r2"] = offload
        if sleep_ttl_secs is not None:
            payload["sleep_ttl_secs"] = int(sleep_ttl_secs)
        body = payload if payload else None
        data = self._request("POST", f"/sandboxes/{_quote(sandbox_id)}/hibernate", body=body)
        return HibernateResult.from_dict(data)

    def wake_sandbox(
        self,
        sandbox_id: str,
        *,
        reason: str | None = None,
        reboot: bool | None = None,
    ) -> WakeResult:
        """POST /api/v1/sandboxes/{id}/wake."""
        payload: dict[str, Any] = {}
        if reason is not None:
            payload["reason"] = reason
        if reboot is not None:
            payload["reboot"] = bool(reboot)
        body = payload if payload else None
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/wake",
            body=body,
            retry=not bool(reboot),
        )
        return WakeResult.from_dict(data)

    def get_keep_awake(self, sandbox_id: str) -> KeepAwakeLease:
        """GET /api/v1/sandboxes/{id}/keep-awake."""
        data = self._request("GET", f"/sandboxes/{_quote(sandbox_id)}/keep-awake")
        return KeepAwakeLease.from_dict(data)

    def set_keep_awake(self, sandbox_id: str, *, duration_secs: int) -> KeepAwakeLease:
        """POST /api/v1/sandboxes/{id}/keep-awake."""
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/keep-awake",
            body={"duration_secs": int(duration_secs)},
        )
        return KeepAwakeLease.from_dict(data)

    def release_keep_awake(self, sandbox_id: str) -> KeepAwakeLease:
        """DELETE /api/v1/sandboxes/{id}/keep-awake."""
        data = self._request("DELETE", f"/sandboxes/{_quote(sandbox_id)}/keep-awake")
        return KeepAwakeLease.from_dict(data)

    def get_sandbox_timeline(
        self,
        sandbox_id: str,
        *,
        since: int | None = None,
        until: int | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> SandboxTimelineResult:
        """GET /api/v1/sandboxes/{id}/timeline."""
        query: dict[str, Any] = {}
        if since is not None:
            query["since"] = int(since)
        if until is not None:
            query["until"] = int(until)
        if limit is not None:
            query["limit"] = int(limit)
        if cursor is not None:
            query["cursor"] = str(cursor)
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/timeline",
            query=query or None,
        )
        return SandboxTimelineResult.from_dict(data)

    def ask_docs(self, query: str, *, limit: int | None = None) -> DocsAskResult:
        """POST /api/v1/docs/ask."""
        payload: dict[str, Any] = {"query": str(query)}
        if limit is not None:
            payload["limit"] = int(limit)
        data = self._request("POST", "/docs/ask", body=payload, retry=True)
        return DocsAskResult.from_dict(data)

    def fork_sandbox(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        mode: str | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        from_checkpoint_id: str | None = None,
        ephemeral: bool | None = None,
        sleep_ttl_secs: int | None = None,
        labels: Mapping[str, str] | None = None,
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
        if ephemeral is not None:
            payload["ephemeral"] = bool(ephemeral)
        if sleep_ttl_secs is not None:
            payload["sleep_ttl_secs"] = int(sleep_ttl_secs)
        if labels is not None:
            payload["labels"] = {str(k): str(v) for k, v in labels.items()}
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

    def list_preview_ports(self, sandbox_id: str) -> PreviewPortsResult:
        """GET /api/v1/sandboxes/{id}/preview-ports."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/preview-ports",
        )
        return PreviewPortsResult.from_dict(data)

    def set_preview_ports(
        self,
        sandbox_id: str,
        ports: Sequence[PreviewPortPolicyInput | Mapping[str, Any]],
    ) -> SetPreviewPortsResult:
        """PUT /api/v1/sandboxes/{id}/preview-ports."""
        serialized = [
            p.to_dict() if isinstance(p, PreviewPortPolicyInput) else dict(p)
            for p in ports
        ]
        data = self._request(
            "PUT",
            f"/sandboxes/{_quote(sandbox_id)}/preview-ports",
            body={"ports": serialized},
        )
        return SetPreviewPortsResult.from_dict(data)

    def delete_preview_port(self, sandbox_id: str, port: int) -> DeletePreviewPortResult:
        """DELETE /api/v1/sandboxes/{id}/preview-ports/{port}."""
        data = self._request(
            "DELETE",
            f"/sandboxes/{_quote(sandbox_id)}/preview-ports/{int(port)}",
        )
        return DeletePreviewPortResult.from_dict(data)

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

    def get_sandbox_right_sizing(
        self,
        sandbox_id: str,
        *,
        range: str = "24h",
    ) -> RightSizingAdvice:
        """GET /api/v1/sandboxes/{id}/right-sizing."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/right-sizing",
            query={"range": range},
        )
        return RightSizingAdvice.from_dict(data)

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
        callback_url: str | None = None,
        callback_secret: str | None = None,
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
        if callback_url is not None:
            payload["callback_url"] = callback_url
        if callback_secret is not None:
            payload["callback_secret"] = callback_secret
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

    def wait_run(
        self,
        sandbox_id: str,
        run_id: str,
        *,
        timeout_secs: int | None = None,
    ) -> RunStatus:
        """POST /api/v1/sandboxes/{id}/runs/{run_id}/wait."""
        effective_wait = min(int(timeout_secs), 120) if timeout_secs and timeout_secs > 0 else 30
        req_timeout = max(self.timeout, float(effective_wait + 15))
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/runs/{_quote(run_id)}/wait",
            query={"timeout_secs": timeout_secs} if timeout_secs is not None else None,
            body={},
            timeout=req_timeout,
        )
        return RunStatus.from_dict(data)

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
        lease_duration: str | None = None,
        passkey_assertion: Mapping[str, Any] | None = None,
    ) -> ResolveApprovalResult:
        """POST /api/v1/sandboxes/{id}/approvals/{approval_id}."""
        payload: dict[str, Any] = {"approved": bool(approved), "reason": reason}
        if lease_duration is not None:
            payload["lease_duration"] = lease_duration
        if passkey_assertion is not None:
            payload["passkey_assertion"] = dict(passkey_assertion)
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/approvals/{_quote(approval_id)}",
            body=payload,
        )
        return ResolveApprovalResult.from_dict(data)

    def list_approval_leases(self, sandbox_id: str) -> list[ApprovalLease]:
        """GET /api/v1/sandboxes/{id}/approval-leases."""
        data = self._request(
            "GET",
            f"/sandboxes/{_quote(sandbox_id)}/approval-leases",
            retry=True,
        )
        items = data.get("leases", []) if isinstance(data, Mapping) else (data or [])
        return [ApprovalLease.from_dict(item) for item in items]

    def revoke_approval_lease(self, sandbox_id: str, lease_id: str) -> ApprovalLease:
        """DELETE /api/v1/sandboxes/{id}/approval-leases/{lease_id}."""
        data = self._request(
            "DELETE",
            f"/sandboxes/{_quote(sandbox_id)}/approval-leases/{_quote(lease_id)}",
        )
        raw = data.get("lease", data) if isinstance(data, Mapping) else {}
        return ApprovalLease.from_dict(raw)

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
            payload = {k: v for k, v in action.items() if v is not None}
        else:
            payload = {"action": action, **{k: v for k, v in kwargs.items() if v is not None}}
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id)}/desktop/input",
            body=payload,
        )
        return DesktopInputResult.from_dict(data)

    def mouse_click(
        self,
        sandbox_id: str,
        x: int,
        y: int,
        *,
        button: int = 1,
        count: int = 1,
        modifiers: Sequence[str] | None = None,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Click at (x, y) with optional button (1..=3), repeat count (1..=10), and modifiers."""
        payload: dict[str, Any] = {
            "action": "mouse_click",
            "x": int(x),
            "y": int(y),
            "button": int(button),
            "count": int(count),
        }
        if modifiers is not None:
            payload["modifiers"] = [str(m) for m in modifiers]
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def double_click(
        self,
        sandbox_id: str,
        x: int,
        y: int,
        *,
        button: int = 1,
        modifiers: Sequence[str] | None = None,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Double-click at (x, y) with optional button (1..=3) and modifiers."""
        payload: dict[str, Any] = {
            "action": "double_click",
            "x": int(x),
            "y": int(y),
            "button": int(button),
        }
        if modifiers is not None:
            payload["modifiers"] = [str(m) for m in modifiers]
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def mouse_down(
        self,
        sandbox_id: str,
        *,
        x: int | None = None,
        y: int | None = None,
        button: int = 1,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Press and hold a mouse button (optionally moving to x/y first)."""
        payload: dict[str, Any] = {
            "action": "mouse_down",
            "button": int(button),
        }
        if x is not None:
            payload["x"] = int(x)
        if y is not None:
            payload["y"] = int(y)
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def mouse_up(
        self,
        sandbox_id: str,
        *,
        x: int | None = None,
        y: int | None = None,
        button: int = 1,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Release a held mouse button (optionally moving to x/y first)."""
        payload: dict[str, Any] = {
            "action": "mouse_up",
            "button": int(button),
        }
        if x is not None:
            payload["x"] = int(x)
        if y is not None:
            payload["y"] = int(y)
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def mouse_drag(
        self,
        sandbox_id: str,
        x: int,
        y: int,
        end_x: int,
        end_y: int,
        *,
        button: int = 1,
        steps: int | None = None,
        modifiers: Sequence[str] | None = None,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Drag from (x, y) to (end_x, end_y) with optional button, steps, and modifiers."""
        payload: dict[str, Any] = {
            "action": "mouse_drag",
            "x": int(x),
            "y": int(y),
            "end_x": int(end_x),
            "end_y": int(end_y),
            "button": int(button),
        }
        if steps is not None:
            payload["steps"] = int(steps)
        if modifiers is not None:
            payload["modifiers"] = [str(m) for m in modifiers]
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def key_down(
        self,
        sandbox_id: str,
        key: str,
        *,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Press and hold a keyboard key until released with key_up."""
        payload: dict[str, Any] = {"action": "key_down", "key": key}
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def key_up(
        self,
        sandbox_id: str,
        key: str,
        *,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Release a previously held keyboard key."""
        payload: dict[str, Any] = {"action": "key_up", "key": key}
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

    def desktop_scroll(
        self,
        sandbox_id: str,
        x: int,
        y: int,
        *,
        delta_y: int = 0,
        delta_x: int = 0,
        modifiers: Sequence[str] | None = None,
        target: str | None = None,
    ) -> DesktopInputResult:
        """Scroll vertically (delta_y) and/or horizontally (delta_x) with optional modifiers."""
        payload: dict[str, Any] = {
            "action": "scroll",
            "x": int(x),
            "y": int(y),
            "delta_y": int(delta_y),
            "delta_x": int(delta_x),
        }
        if modifiers is not None:
            payload["modifiers"] = [str(m) for m in modifiers]
        if target is not None:
            payload["target"] = target
        return self.desktop_input(sandbox_id, payload)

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
        self._request("DELETE", f"/snapshots/{_quote_snapshot_id(snapshot_id)}", expect_empty=True)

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

    def list_credential_packs(self) -> CredentialPacksDiscoveryResponse:
        """GET /api/v1/credential-packs."""
        data = self._request("GET", "/credential-packs")
        return CredentialPacksDiscoveryResponse.from_dict(data or {})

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
        secret_kind: str | None = None,
        description: str | None = None,
        allowed_domains: list[str] | None = None,
    ) -> SecretView:
        """POST /api/v1/secrets."""
        payload: dict[str, Any] = {"name": name, "value": value}
        if secret_kind is not None:
            payload["secret_kind"] = secret_kind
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
        secret_kind: str | None = None,
        description: str | None = None,
        allowed_domains: list[str] | None = None,
    ) -> SecretView:
        """PUT /api/v1/secrets/{name}."""
        payload: dict[str, Any] = {}
        if value is not None:
            payload["value"] = value
        if secret_kind is not None:
            payload["secret_kind"] = secret_kind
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
        sandbox_ids: list[str] | None = None,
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
        if sandbox_ids is not None:
            payload["sandbox_ids"] = list(sandbox_ids)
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

    def get_self_api_key(self) -> ApiKeySelfView:
        """GET /api/v1/api-keys/self."""
        data = self._request("GET", "/api-keys/self")
        return ApiKeySelfView.from_dict(data)

    def attenuate_api_key(
        self,
        *,
        name: str | None = None,
        scopes: list[str] | None = None,
        sandbox_ids: list[str] | None = None,
        expires_in_secs: int | None = None,
        expires_in_days: int | None = None,
        max_ttl_secs: int | None = None,
        ttl_preset: str | None = None,
    ) -> ApiKeyView:
        """POST /api/v1/api-keys/attenuate."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if scopes is not None:
            payload["scopes"] = list(scopes)
        if sandbox_ids is not None:
            payload["sandbox_ids"] = list(sandbox_ids)
        if expires_in_secs is not None:
            payload["expires_in_secs"] = int(expires_in_secs)
        if expires_in_days is not None:
            payload["expires_in_days"] = int(expires_in_days)
        if max_ttl_secs is not None:
            payload["max_ttl_secs"] = int(max_ttl_secs)
        if ttl_preset is not None:
            payload["ttl_preset"] = ttl_preset
        data = self._request("POST", "/api-keys/attenuate", body=payload)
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

    def update_api_key(
        self,
        key_id: str,
        *,
        enabled: bool | None = None,
        name: str | None = None,
    ) -> ApiKeyView:
        """PATCH /api/v1/api-keys/{id}."""
        payload: dict[str, Any] = {}
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if name is not None:
            payload["name"] = name
        data = self._request("PATCH", f"/api-keys/{_quote(key_id)}", body=payload)
        return ApiKeyView.from_dict(data)

    def rotate_api_key(
        self,
        key_id: str,
        *,
        grace_period_secs: int | None = None,
        expires_in_days: int | None = None,
    ) -> ApiKeyRotatedView:
        """POST /api/v1/api-keys/{id}/rotate."""
        payload: dict[str, Any] = {}
        if grace_period_secs is not None:
            payload["grace_period_secs"] = int(grace_period_secs)
        if expires_in_days is not None:
            payload["expires_in_days"] = int(expires_in_days)
        data = self._request("POST", f"/api-keys/{_quote(key_id)}/rotate", body=payload)
        return ApiKeyRotatedView.from_dict(data)

    def get_api_key_usage(self, key_id: str) -> ApiKeyUsageView:
        """GET /api/v1/api-keys/{id}/usage."""
        data = self._request("GET", f"/api-keys/{_quote(key_id)}/usage")
        return ApiKeyUsageView.from_dict(data)

    def revoke_api_key(self, key_id: str, *, cascade: bool | None = None) -> None:
        """DELETE /api/v1/api-keys/{id} (204 No Content)."""
        query = None if cascade is None else {"cascade": "true" if cascade else "false"}
        self._request("DELETE", f"/api-keys/{_quote(key_id)}", query=query, expect_empty=True)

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

    def list_vlan_grants(self, id_or_slug: str) -> list[VlanServiceGrant]:
        """GET /api/v1/vlans/{id}/grants."""
        data = self._request("GET", f"/vlans/{_quote(id_or_slug)}/grants")
        items = data.get("grants", []) if isinstance(data, Mapping) else data
        return [VlanServiceGrant.from_dict(item) for item in (items or [])]

    def create_vlan_grant(
        self,
        id_or_slug: str,
        *,
        target_sandbox_id: str,
        target_port: int,
        source_sandbox_id: str | None = None,
        protocol: str = "tcp",
        wake_on_connect: bool = True,
        label: str | None = None,
    ) -> VlanServiceGrant:
        """POST /api/v1/vlans/{id}/grants."""
        payload: dict[str, Any] = {
            "target_sandbox_id": target_sandbox_id.strip(),
            "target_port": int(target_port),
            "protocol": protocol.strip() or "tcp",
            "wake_on_connect": bool(wake_on_connect),
        }
        if source_sandbox_id is not None and source_sandbox_id.strip():
            payload["source_sandbox_id"] = source_sandbox_id.strip()
        if label is not None and label.strip():
            payload["label"] = label.strip()
        data = self._request("POST", f"/vlans/{_quote(id_or_slug)}/grants", body=payload)
        raw = data.get("grant") if isinstance(data, Mapping) and "grant" in data else data
        return VlanServiceGrant.from_dict(raw or {})

    def delete_vlan_grant(self, id_or_slug: str, grant_id: str) -> dict[str, Any]:
        """DELETE /api/v1/vlans/{id}/grants/{grant_id}."""
        return dict(
            self._request(
                "DELETE",
                f"/vlans/{_quote(id_or_slug)}/grants/{_quote(grant_id)}",
            )
            or {}
        )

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
        sandbox_labels: Mapping[str, str] | None = None,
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
        if sandbox_labels is not None:
            payload["sandbox_labels"] = {str(k): str(v) for k, v in sandbox_labels.items()}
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
        allowed_github_actors: Sequence[str] | None = None,
        onboarding_scope: str | None = None,
        runner_group_name: str | None = None,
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
        if allowed_github_actors is not None:
            body["allowed_github_actors"] = [str(a) for a in allowed_github_actors]
        if onboarding_scope is not None:
            body["onboarding_scope"] = str(onboarding_scope)
        if runner_group_name is not None:
            body["runner_group_name"] = str(runner_group_name)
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
        allowed_github_actors: Sequence[str] | None = None,
        onboarding_scope: str | None = None,
        runner_group_name: str | None = None,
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
        if allowed_github_actors is not None:
            body["allowed_github_actors"] = [str(a) for a in allowed_github_actors]
        if onboarding_scope is not None:
            body["onboarding_scope"] = str(onboarding_scope)
        if runner_group_name is not None:
            body["runner_group_name"] = str(runner_group_name)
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

    def debug_gha_job(
        self,
        job_id: str,
        *,
        name: str | None = None,
        size: str | None = None,
        ttl_secs: int | None = None,
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        include_snapshot: bool | None = None,
        race_count: int | None = None,
    ) -> DebugGhaJobResult:
        """POST /api/v1/integrations/github-actions/jobs/{job_id}/debug."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if size is not None:
            payload["size"] = size
        if ttl_secs is not None:
            payload["ttl_secs"] = int(ttl_secs)
        if network_policy is not None:
            payload["network_policy"] = (
                network_policy.to_dict()
                if isinstance(network_policy, NetworkPolicy)
                else dict(network_policy)
            )
        if include_snapshot is not None:
            payload["include_snapshot"] = bool(include_snapshot)
        if race_count is not None:
            payload["race_count"] = int(race_count)
        data = self._request(
            "POST",
            f"/integrations/github-actions/jobs/{_quote(job_id)}/debug",
            body=payload,
        )
        return DebugGhaJobResult.from_dict(data)

    def get_gha_job_right_sizing(self, job_id: str) -> RightSizingAdvice:
        """GET /api/v1/integrations/github-actions/jobs/{job_id}/right-sizing."""
        data = self._request(
            "GET",
            f"/integrations/github-actions/jobs/{_quote(job_id)}/right-sizing",
        )
        return RightSizingAdvice.from_dict(data)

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
        runner_group_name: str | None = None,
        onboarding_scope: str | None = None,
        allowed_github_actors: Sequence[str] | None = None,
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
        if runner_group_name is not None:
            payload["runner_group_name"] = str(runner_group_name)
        if onboarding_scope is not None:
            payload["onboarding_scope"] = str(onboarding_scope)
        if allowed_github_actors is not None:
            payload["allowed_github_actors"] = [str(a) for a in allowed_github_actors]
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
    # Organization OpenTelemetry OTLP/HTTP Exporter (Pro & Scale)
    # ------------------------------------------------------------------

    def get_otel_config(self) -> OtelExporterConfig:
        """GET /api/v1/observability/otel."""
        data = self._request("GET", "/observability/otel")
        return OtelExporterConfig.from_dict(data or {})

    def set_otel_config(
        self,
        *,
        enabled: bool,
        endpoint_url: str,
        headers: Mapping[str, str] | None = None,
        auth_secret_ref: str | None = None,
        include_events: Sequence[str] | None = None,
    ) -> OtelExporterConfig:
        """PUT /api/v1/observability/otel."""
        payload: dict[str, Any] = {
            "enabled": bool(enabled),
            "endpoint_url": endpoint_url,
        }
        if headers is not None:
            payload["headers"] = dict(headers)
        if auth_secret_ref is not None:
            payload["auth_secret_ref"] = auth_secret_ref
        if include_events is not None:
            payload["include_events"] = list(include_events)
        data = self._request("PUT", "/observability/otel", body=payload)
        return OtelExporterConfig.from_dict(data or {})

    def delete_otel_config(self) -> dict[str, Any]:
        """DELETE /api/v1/observability/otel."""
        return dict(self._request("DELETE", "/observability/otel") or {})

    def test_otel_config(self) -> OtelTestResult:
        """POST /api/v1/observability/otel/test."""
        data = self._request("POST", "/observability/otel/test", body={})
        return OtelTestResult.from_dict(data or {})

    # ------------------------------------------------------------------
    # Observability Alarms
    # ------------------------------------------------------------------

    def list_alarms(
        self,
        *,
        sandbox_id: str | None = None,
        status: str | None = None,
    ) -> list[Alarm]:
        """GET /api/v1/alarms."""
        query: dict[str, Any] = {}
        if sandbox_id is not None:
            query["sandbox_id"] = sandbox_id
        if status is not None:
            query["status"] = status
        data = self._request("GET", "/alarms", query=query or None)
        items = data.get("alarms", []) if isinstance(data, Mapping) else (data or [])
        return [Alarm.from_dict(item) for item in items if isinstance(item, Mapping)]

    def create_alarm(
        self,
        *,
        name: str,
        target: AlarmTarget | Mapping[str, Any],
        condition: AlarmCondition | Mapping[str, Any],
        description: str | None = None,
        enabled: bool | None = None,
        when_not_running: str | None = None,
        not_running_grace_secs: int | None = None,
        startup_grace_secs: int | None = None,
        repeat_interval_secs: int | None = None,
        notify_on_resolve: bool | None = None,
        channels: AlarmChannels | Mapping[str, Any] | None = None,
    ) -> AlarmMutationResult:
        """POST /api/v1/alarms."""
        payload: dict[str, Any] = {
            "name": name,
            "target": target.to_dict() if isinstance(target, AlarmTarget) else dict(target),
            "condition": (
                condition.to_dict() if isinstance(condition, AlarmCondition) else dict(condition)
            ),
        }
        if description is not None:
            payload["description"] = description
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if when_not_running is not None:
            payload["when_not_running"] = when_not_running
        if not_running_grace_secs is not None:
            payload["not_running_grace_secs"] = int(not_running_grace_secs)
        if startup_grace_secs is not None:
            payload["startup_grace_secs"] = int(startup_grace_secs)
        if repeat_interval_secs is not None:
            payload["repeat_interval_secs"] = int(repeat_interval_secs)
        if notify_on_resolve is not None:
            payload["notify_on_resolve"] = bool(notify_on_resolve)
        if channels is not None:
            payload["channels"] = (
                channels.to_dict() if isinstance(channels, AlarmChannels) else dict(channels)
            )
        data = self._request("POST", "/alarms", body=payload)
        return AlarmMutationResult.from_dict(data if isinstance(data, Mapping) else {})

    def get_alarm(self, alarm_id: str) -> Alarm:
        """GET /api/v1/alarms/{id}."""
        data = self._request("GET", f"/alarms/{_quote(alarm_id, 'alarm_id')}")
        raw = data.get("alarm", data) if isinstance(data, Mapping) else {}
        return Alarm.from_dict(raw if isinstance(raw, Mapping) else {})

    def update_alarm(
        self,
        alarm_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        enabled: bool | None = None,
        target: AlarmTarget | Mapping[str, Any] | None = None,
        condition: AlarmCondition | Mapping[str, Any] | None = None,
        when_not_running: str | None = None,
        not_running_grace_secs: int | None = None,
        startup_grace_secs: int | None = None,
        repeat_interval_secs: int | None = None,
        notify_on_resolve: bool | None = None,
        channels: AlarmChannels | Mapping[str, Any] | None = None,
    ) -> AlarmMutationResult:
        """PATCH /api/v1/alarms/{id}."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if description is not None:
            payload["description"] = description
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if target is not None:
            payload["target"] = (
                target.to_dict() if isinstance(target, AlarmTarget) else dict(target)
            )
        if condition is not None:
            payload["condition"] = (
                condition.to_dict() if isinstance(condition, AlarmCondition) else dict(condition)
            )
        if when_not_running is not None:
            payload["when_not_running"] = when_not_running
        if not_running_grace_secs is not None:
            payload["not_running_grace_secs"] = int(not_running_grace_secs)
        if startup_grace_secs is not None:
            payload["startup_grace_secs"] = int(startup_grace_secs)
        if repeat_interval_secs is not None:
            payload["repeat_interval_secs"] = int(repeat_interval_secs)
        if notify_on_resolve is not None:
            payload["notify_on_resolve"] = bool(notify_on_resolve)
        if channels is not None:
            payload["channels"] = (
                channels.to_dict() if isinstance(channels, AlarmChannels) else dict(channels)
            )
        data = self._request("PATCH", f"/alarms/{_quote(alarm_id, 'alarm_id')}", body=payload)
        return AlarmMutationResult.from_dict(data if isinstance(data, Mapping) else {})

    def delete_alarm(self, alarm_id: str) -> None:
        """DELETE /api/v1/alarms/{id} (204 No Content)."""
        self._request("DELETE", f"/alarms/{_quote(alarm_id, 'alarm_id')}", expect_empty=True)

    def mute_alarm(self, alarm_id: str, *, duration_secs: int) -> Alarm:
        """POST /api/v1/alarms/{id}/mute."""
        data = self._request(
            "POST",
            f"/alarms/{_quote(alarm_id, 'alarm_id')}/mute",
            body={"duration_secs": int(duration_secs)},
        )
        raw = data.get("alarm", data) if isinstance(data, Mapping) else {}
        return Alarm.from_dict(raw if isinstance(raw, Mapping) else {})

    def test_alarm(self, alarm_id: str) -> list[AlarmChannelTestResult]:
        """POST /api/v1/alarms/{id}/test."""
        data = self._request("POST", f"/alarms/{_quote(alarm_id, 'alarm_id')}/test", body={})
        items = data.get("results", []) if isinstance(data, Mapping) else (data or [])
        return [
            AlarmChannelTestResult.from_dict(item) for item in items if isinstance(item, Mapping)
        ]

    def list_alarm_events(
        self,
        alarm_id: str,
        *,
        limit: int | None = None,
    ) -> list[AlarmEvent]:
        """GET /api/v1/alarms/{id}/events."""
        query: dict[str, Any] = {}
        if limit is not None:
            query["limit"] = int(limit)
        data = self._request(
            "GET",
            f"/alarms/{_quote(alarm_id, 'alarm_id')}/events",
            query=query or None,
        )
        items = data.get("events", []) if isinstance(data, Mapping) else (data or [])
        return [AlarmEvent.from_dict(item) for item in items if isinstance(item, Mapping)]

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
        labels: Mapping[str, str] | None = None,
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
        if labels is not None:
            payload["labels"] = {str(k): str(v) for k, v in labels.items()}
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

    # -------------------------------------------------------------------------
    # BYO Upstream Egress Proxy & OIDC Workload Identity / Cloud WIF
    # -------------------------------------------------------------------------

    def test_upstream_proxy(
        self,
        sandbox_id: str,
        *,
        upstream_proxy: UpstreamProxyConfig | Mapping[str, Any] | None = None,
        timeout_secs: int | None = None,
    ) -> TestUpstreamProxyResult:
        """POST /api/v1/sandboxes/{id}/network-policy/test-upstream"""
        payload: dict[str, Any] = {}
        if upstream_proxy is not None:
            payload["upstream_proxy"] = (
                upstream_proxy.to_dict()
                if isinstance(upstream_proxy, UpstreamProxyConfig)
                else dict(upstream_proxy)
            )
        if timeout_secs is not None:
            payload["timeout_secs"] = int(timeout_secs)
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id, 'sandbox_id')}/network-policy/test-upstream",
            body=payload,
        )
        return TestUpstreamProxyResult.from_dict(data or {})

    def mint_sandbox_oidc_token(
        self,
        sandbox_id: str,
        *,
        audience: str,
        ttl_secs: int | None = None,
        grant_id: str | None = None,
    ) -> MintSandboxOidcTokenResult:
        """POST /api/v1/sandboxes/{id}/oidc-token"""
        payload: dict[str, Any] = {"audience": audience}
        if ttl_secs is not None:
            payload["ttl_secs"] = int(ttl_secs)
        if grant_id is not None:
            payload["grant_id"] = grant_id
        data = self._request(
            "POST",
            f"/sandboxes/{_quote(sandbox_id, 'sandbox_id')}/oidc-token",
            body=payload,
        )
        return MintSandboxOidcTokenResult.from_dict(data or {})

    def get_oidc_jwks(self) -> OidcJwksResult:
        """GET /.well-known/jwks.json"""
        data = self._request("GET", "/.well-known/jwks.json", auth=False, retry=True)
        return OidcJwksResult.from_dict(data or {})

    def list_oidc_trust_bindings(self) -> list[OidcTrustBinding]:
        """GET /api/v1/auth/oidc-trust-bindings"""
        data = self._request("GET", "/auth/oidc-trust-bindings", retry=True)
        return [OidcTrustBinding.from_dict(item) for item in (data or [])]

    def create_oidc_trust_binding(
        self,
        *,
        name: str,
        issuer: str,
        audience: str,
        granted_scopes: list[str],
        jwks_uri: str | None = None,
        subject_pattern: str | None = None,
        claim_match: Mapping[str, str] | None = None,
        max_ttl_secs: int | None = None,
    ) -> OidcTrustBinding:
        """POST /api/v1/auth/oidc-trust-bindings"""
        payload: dict[str, Any] = {
            "name": name,
            "issuer": issuer,
            "audience": audience,
            "granted_scopes": list(granted_scopes),
        }
        if jwks_uri is not None:
            payload["jwks_uri"] = jwks_uri
        if subject_pattern is not None:
            payload["subject_pattern"] = subject_pattern
        if claim_match is not None:
            payload["claim_match"] = dict(claim_match)
        if max_ttl_secs is not None:
            payload["max_ttl_secs"] = int(max_ttl_secs)
        data = self._request("POST", "/auth/oidc-trust-bindings", body=payload)
        return OidcTrustBinding.from_dict(data or {})

    def delete_oidc_trust_binding(self, binding_id: str) -> None:
        """DELETE /api/v1/auth/oidc-trust-bindings/{id}"""
        self._request(
            "DELETE",
            f"/auth/oidc-trust-bindings/{_quote(binding_id, 'binding_id')}",
            expect_empty=True,
        )

    def list_passkeys(self) -> list[UserPasskey]:
        """GET /api/v1/auth/passkeys"""
        data = self._request("GET", "/auth/passkeys", retry=True)
        items = data.get("passkeys", []) if isinstance(data, Mapping) else (data or [])
        return [UserPasskey.from_dict(item) for item in items]

    def start_passkey_registration(self, *, label: str = "") -> dict[str, Any]:
        """POST /api/v1/auth/passkeys/register/start"""
        body: dict[str, Any] = {}
        if label:
            body["label"] = label
        return dict(self._request("POST", "/auth/passkeys/register/start", body=body) or {})

    def finish_passkey_registration(
        self,
        *,
        challenge_id: str,
        credential: Mapping[str, Any],
        label: str = "",
    ) -> UserPasskey:
        """POST /api/v1/auth/passkeys/register/finish"""
        data = self._request(
            "POST",
            "/auth/passkeys/register/finish",
            body={
                "challenge_id": challenge_id,
                "label": label,
                "credential": dict(credential),
            },
        )
        raw = data.get("passkey", data) if isinstance(data, Mapping) else {}
        return UserPasskey.from_dict(raw)

    def delete_passkey(self, passkey_id: str) -> dict[str, Any]:
        """DELETE /api/v1/auth/passkeys/{id}"""
        return dict(
            self._request("DELETE", f"/auth/passkeys/{_quote(passkey_id, 'passkey_id')}") or {}
        )

    def start_passkey_step_up(
        self,
        *,
        approval_id: str,
        sandbox_id: str | None = None,
    ) -> dict[str, Any]:
        """POST /api/v1/auth/passkeys/step-up/start"""
        body: dict[str, Any] = {"approval_id": approval_id}
        if sandbox_id:
            body["sandbox_id"] = sandbox_id
        return dict(self._request("POST", "/auth/passkeys/step-up/start", body=body) or {})

    def exchange_oidc_token(
        self,
        *,
        binding_id: str,
        token: str,
        ttl_secs: int | None = None,
    ) -> OidcTokenExchangeResult:
        """POST /api/v1/auth/oidc/exchange"""
        if not isinstance(binding_id, str) or not binding_id.strip():
            raise Ring0Error(
                "binding_id is required for OIDC token exchange",
                code="invalid_argument",
            )
        if not isinstance(token, str) or not token.strip():
            raise Ring0Error(
                "token is required for OIDC token exchange",
                code="invalid_argument",
            )
        payload: dict[str, Any] = {"binding_id": binding_id.strip(), "token": token}
        if ttl_secs is not None:
            payload["ttl_secs"] = int(ttl_secs)
        data = self._request(
            "POST",
            "/auth/oidc/exchange",
            body=payload,
            auth=False,
            require_secure_transport=True,
        )
        return OidcTokenExchangeResult.from_dict(data or {})
