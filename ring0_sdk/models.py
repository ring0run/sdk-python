"""Typed dataclasses matching the ring0.run Control Plane API (/api/v1) payloads."""

from __future__ import annotations

import base64
import builtins
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

WebhookEvent = Literal[
    "ready",
    "hibernated",
    "woken",
    "forked",
    "resized",
    "stopped",
    "destroyed",
    "approval_required",
    "doom_loop_triggered",
    "run.completed",
    "run.failed",
    "idle_warning",
    "ttl_expiring",
    "alarm.firing",
    "alarm.resolved",
]

WEBHOOK_EVENTS: tuple[str, ...] = (
    "ready",
    "hibernated",
    "woken",
    "forked",
    "resized",
    "stopped",
    "destroyed",
    "approval_required",
    "doom_loop_triggered",
    "run.completed",
    "run.failed",
    "idle_warning",
    "ttl_expiring",
    "alarm.firing",
    "alarm.resolved",
)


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
    inject_in_json_body: bool = False
    secret_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
            "header_name": self.header_name,
            "placeholder": self.placeholder,
            "secret_ref": self.secret_ref,
            "forward_url": self.forward_url,
            "attach_oidc_token": self.attach_oidc_token,
        }
        if self.inject_in_json_body:
            out["inject_in_json_body"] = True
        if self.secret_kind:
            out["secret_kind"] = self.secret_kind
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CredentialRule:
        return cls(
            domain=str(data["domain"]),
            header_name=str(data.get("header_name") or ""),
            placeholder=str(data.get("placeholder") or ""),
            secret_ref=str(data["secret_ref"]),
            methods=list(data.get("methods") or []),
            path_prefix=str(data.get("path_prefix") or ""),
            forward_url=str(data.get("forward_url") or ""),
            attach_oidc_token=bool(data.get("attach_oidc_token", False)),
            inject_in_json_body=bool(data.get("inject_in_json_body", False)),
            secret_kind=str(data.get("secret_kind") or ""),
        )


@dataclass(slots=True)
class L7Rule:
    action: str
    domain: str
    id: str = ""
    methods: list[str] = field(default_factory=list)
    negate_methods: bool = False
    path_prefix: str = ""
    path_regex: str = ""
    query_match: dict[str, str] = field(default_factory=dict)
    header_match: dict[str, str] = field(default_factory=dict)
    deny_status: int | None = None
    deny_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "action": self.action,
            "domain": self.domain,
        }
        if self.id:
            out["id"] = self.id
        if self.methods:
            out["methods"] = list(self.methods)
        if self.negate_methods:
            out["negate_methods"] = True
        if self.path_prefix:
            out["path_prefix"] = self.path_prefix
        if self.path_regex:
            out["path_regex"] = self.path_regex
        if self.query_match:
            out["query_match"] = dict(self.query_match)
        if self.header_match:
            out["header_match"] = dict(self.header_match)
        if self.deny_status is not None:
            out["deny_status"] = int(self.deny_status)
        if self.deny_reason:
            out["deny_reason"] = self.deny_reason
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> L7Rule:
        raw_status = data.get("deny_status")
        return cls(
            id=str(data.get("id") or ""),
            action=str(data.get("action") or "deny"),
            domain=str(data["domain"]),
            methods=list(data.get("methods") or []),
            negate_methods=bool(data.get("negate_methods", False)),
            path_prefix=str(data.get("path_prefix") or ""),
            path_regex=str(data.get("path_regex") or ""),
            query_match={str(k): str(v) for k, v in (data.get("query_match") or {}).items()},
            header_match={str(k): str(v) for k, v in (data.get("header_match") or {}).items()},
            deny_status=int(raw_status) if raw_status is not None else None,
            deny_reason=str(data.get("deny_reason") or ""),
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
    hibernate_after_secs: int = 0
    require_passkey: bool = False
    allowed_lease_durations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
            "webhook_url": self.webhook_url,
            "timeout_secs": int(self.timeout_secs),
        }
        if self.hibernate_after_secs:
            out["hibernate_after_secs"] = int(self.hibernate_after_secs)
        if self.require_passkey:
            out["require_passkey"] = True
        if self.allowed_lease_durations:
            out["allowed_lease_durations"] = list(self.allowed_lease_durations)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApprovalRule:
        return cls(
            id=str(data["id"]),
            domain=str(data["domain"]),
            methods=list(data.get("methods") or []),
            path_prefix=str(data.get("path_prefix") or ""),
            webhook_url=str(data.get("webhook_url") or ""),
            timeout_secs=int(data.get("timeout_secs", 300)),
            hibernate_after_secs=int(data.get("hibernate_after_secs", 0)),
            require_passkey=bool(data.get("require_passkey", False)),
            allowed_lease_durations=list(data.get("allowed_lease_durations") or []),
        )


@dataclass(slots=True)
class GitPushRule:
    domain: str
    id: str = ""
    repo_prefix: str = ""
    allow_ref_prefixes: list[str] = field(default_factory=list)
    protected_refs: list[str] = field(default_factory=list)
    require_approval_on_protected: bool = True
    require_approval_on_delete: bool = True
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "domain": self.domain,
            "repo_prefix": self.repo_prefix,
            "allow_ref_prefixes": list(self.allow_ref_prefixes),
            "protected_refs": list(self.protected_refs),
            "require_approval_on_protected": bool(self.require_approval_on_protected),
            "require_approval_on_delete": bool(self.require_approval_on_delete),
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GitPushRule:
        return cls(
            id=str(data.get("id") or ""),
            domain=str(data["domain"]),
            repo_prefix=str(data.get("repo_prefix") or ""),
            allow_ref_prefixes=list(data.get("allow_ref_prefixes") or []),
            protected_refs=list(data.get("protected_refs") or []),
            require_approval_on_protected=bool(data.get("require_approval_on_protected", True)),
            require_approval_on_delete=bool(data.get("require_approval_on_delete", True)),
            approval_timeout_secs=int(data.get("approval_timeout_secs", 300)),
            approval_hibernate_after_secs=int(data.get("approval_hibernate_after_secs", 0)),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class PostgresProxyRule:
    upstream_host: str
    id: str = ""
    host_alias: str = ""
    listen_port: int = 5432
    upstream_port: int = 5432
    upstream_database: str = ""
    upstream_user: str = ""
    upstream_password: str = ""
    upstream_tls: bool = True
    dummy_user: str = ""
    dummy_password: str = ""
    mode: str = "approve_writes"
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "upstream_database": self.upstream_database,
            "upstream_user": self.upstream_user,
            "upstream_password": self.upstream_password,
            "upstream_tls": bool(self.upstream_tls),
            "dummy_user": self.dummy_user,
            "dummy_password": self.dummy_password,
            "mode": self.mode,
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PostgresProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or ""),
            listen_port=int(data.get("listen_port", 5432)),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port", 5432)),
            upstream_database=str(data.get("upstream_database") or ""),
            upstream_user=str(data.get("upstream_user") or ""),
            upstream_password=str(data.get("upstream_password") or ""),
            upstream_tls=bool(data.get("upstream_tls", True)),
            dummy_user=str(data.get("dummy_user") or ""),
            dummy_password=str(data.get("dummy_password") or ""),
            mode=str(data.get("mode") or "approve_writes"),
            approval_timeout_secs=int(data.get("approval_timeout_secs", 300)),
            approval_hibernate_after_secs=int(data.get("approval_hibernate_after_secs", 0)),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class SshProxyRule:
    upstream_host: str
    id: str = ""
    host_alias: str = "ssh.internal"
    listen_port: int = 22
    upstream_port: int = 22
    upstream_user: str = ""
    credential_value: str = ""
    dummy_user: str = ""
    upstream_host_key_sha256: str = ""
    allow_commands: list[str] = field(default_factory=list)
    allow_ref_prefixes: list[str] = field(default_factory=list)
    protected_refs: list[str] = field(default_factory=list)
    require_approval_on_protected: bool = True
    require_approval_on_delete: bool = True
    require_approval_on_unknown_cmd: bool = False
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "upstream_user": self.upstream_user,
            "credential_value": self.credential_value,
            "dummy_user": self.dummy_user,
            "upstream_host_key_sha256": self.upstream_host_key_sha256,
            "allow_commands": list(self.allow_commands),
            "allow_ref_prefixes": list(self.allow_ref_prefixes),
            "protected_refs": list(self.protected_refs),
            "require_approval_on_protected": bool(self.require_approval_on_protected),
            "require_approval_on_delete": bool(self.require_approval_on_delete),
            "require_approval_on_unknown_cmd": bool(self.require_approval_on_unknown_cmd),
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SshProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or "ssh.internal"),
            listen_port=int(data.get("listen_port") or 22),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port") or 22),
            upstream_user=str(data.get("upstream_user") or ""),
            credential_value=str(data.get("credential_value") or ""),
            dummy_user=str(data.get("dummy_user") or ""),
            upstream_host_key_sha256=str(data.get("upstream_host_key_sha256") or ""),
            allow_commands=list(data.get("allow_commands") or []),
            allow_ref_prefixes=list(data.get("allow_ref_prefixes") or []),
            protected_refs=list(data.get("protected_refs") or []),
            require_approval_on_protected=bool(data.get("require_approval_on_protected", True)),
            require_approval_on_delete=bool(data.get("require_approval_on_delete", True)),
            require_approval_on_unknown_cmd=bool(
                data.get("require_approval_on_unknown_cmd", False)
            ),
            approval_timeout_secs=(
                int(data["approval_timeout_secs"])
                if data.get("approval_timeout_secs") is not None
                else 300
            ),
            approval_hibernate_after_secs=(
                int(data["approval_hibernate_after_secs"])
                if data.get("approval_hibernate_after_secs") is not None
                else 0
            ),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class RedisProxyRule:
    upstream_host: str
    id: str = ""
    host_alias: str = "redis.internal"
    listen_port: int = 6379
    upstream_port: int = 6379
    upstream_username: str = ""
    upstream_password: str = ""
    upstream_tls: bool = True
    upstream_db: int = 0
    dummy_password: str = ""
    mode: str = "read_only"
    allow_key_prefixes: list[str] = field(default_factory=list)
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "upstream_username": self.upstream_username,
            "upstream_password": self.upstream_password,
            "upstream_tls": bool(self.upstream_tls),
            "upstream_db": int(self.upstream_db),
            "dummy_password": self.dummy_password,
            "mode": self.mode,
            "allow_key_prefixes": list(self.allow_key_prefixes),
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RedisProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or "redis.internal"),
            listen_port=int(data.get("listen_port") or 6379),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port") or 6379),
            upstream_username=str(data.get("upstream_username") or ""),
            upstream_password=str(data.get("upstream_password") or ""),
            upstream_tls=(
                bool(data["upstream_tls"]) if data.get("upstream_tls") is not None else True
            ),
            upstream_db=(
                int(data["upstream_db"]) if data.get("upstream_db") is not None else 0
            ),
            dummy_password=str(data.get("dummy_password") or ""),
            mode=str(data.get("mode") or "read_only"),
            allow_key_prefixes=list(data.get("allow_key_prefixes") or []),
            approval_timeout_secs=(
                int(data["approval_timeout_secs"])
                if data.get("approval_timeout_secs") is not None
                else 300
            ),
            approval_hibernate_after_secs=(
                int(data["approval_hibernate_after_secs"])
                if data.get("approval_hibernate_after_secs") is not None
                else 0
            ),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class MySqlProxyRule:
    upstream_host: str
    upstream_user: str = ""
    upstream_password: str = ""
    id: str = ""
    host_alias: str = "mysql.internal"
    listen_port: int = 3306
    upstream_port: int = 3306
    upstream_database: str = ""
    upstream_tls: bool = True
    dummy_user: str = ""
    dummy_password: str = ""
    mode: str = "read_only"
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "upstream_database": self.upstream_database,
            "upstream_user": self.upstream_user,
            "upstream_password": self.upstream_password,
            "upstream_tls": bool(self.upstream_tls),
            "dummy_user": self.dummy_user,
            "dummy_password": self.dummy_password,
            "mode": self.mode,
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MySqlProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or "mysql.internal"),
            listen_port=int(data.get("listen_port") or 3306),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port") or 3306),
            upstream_database=str(data.get("upstream_database") or ""),
            upstream_user=str(data.get("upstream_user") or ""),
            upstream_password=str(data.get("upstream_password") or ""),
            upstream_tls=(
                bool(data["upstream_tls"]) if data.get("upstream_tls") is not None else True
            ),
            dummy_user=str(data.get("dummy_user") or ""),
            dummy_password=str(data.get("dummy_password") or ""),
            mode=str(data.get("mode") or "read_only"),
            approval_timeout_secs=(
                int(data["approval_timeout_secs"])
                if data.get("approval_timeout_secs") is not None
                else 300
            ),
            approval_hibernate_after_secs=(
                int(data["approval_hibernate_after_secs"])
                if data.get("approval_hibernate_after_secs") is not None
                else 0
            ),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class MongoProxyRule:
    upstream_host: str
    upstream_user: str = ""
    upstream_password: str = ""
    id: str = ""
    host_alias: str = "mongo.internal"
    listen_port: int = 27017
    upstream_port: int = 27017
    upstream_database: str = ""
    auth_source: str = "admin"
    upstream_tls: bool = True
    dummy_user: str = ""
    dummy_password: str = ""
    mode: str = "read_only"
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "upstream_database": self.upstream_database,
            "auth_source": self.auth_source,
            "upstream_user": self.upstream_user,
            "upstream_password": self.upstream_password,
            "upstream_tls": bool(self.upstream_tls),
            "dummy_user": self.dummy_user,
            "dummy_password": self.dummy_password,
            "mode": self.mode,
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MongoProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or "mongo.internal"),
            listen_port=int(data.get("listen_port") or 27017),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port") or 27017),
            upstream_database=str(data.get("upstream_database") or ""),
            auth_source=str(data.get("auth_source") or "admin"),
            upstream_user=str(data.get("upstream_user") or ""),
            upstream_password=str(data.get("upstream_password") or ""),
            upstream_tls=(
                bool(data["upstream_tls"]) if data.get("upstream_tls") is not None else True
            ),
            dummy_user=str(data.get("dummy_user") or ""),
            dummy_password=str(data.get("dummy_password") or ""),
            mode=str(data.get("mode") or "read_only"),
            approval_timeout_secs=(
                int(data["approval_timeout_secs"])
                if data.get("approval_timeout_secs") is not None
                else 300
            ),
            approval_hibernate_after_secs=(
                int(data["approval_hibernate_after_secs"])
                if data.get("approval_hibernate_after_secs") is not None
                else 0
            ),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class KafkaProxyRule:
    upstream_host: str
    id: str = ""
    host_alias: str = "kafka.internal"
    listen_port: int = 9092
    upstream_port: int = 9092
    sasl_mechanism: str = "SCRAM-SHA-256"
    sasl_username: str = ""
    sasl_password: str = ""
    upstream_tls: bool = True
    dummy_username: str = ""
    dummy_password: str = ""
    mode: str = "read_only"
    allow_topics: list[str] = field(default_factory=list)
    approval_timeout_secs: int = 300
    approval_hibernate_after_secs: int = 0
    approval_webhook_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host_alias": self.host_alias,
            "listen_port": int(self.listen_port),
            "upstream_host": self.upstream_host,
            "upstream_port": int(self.upstream_port),
            "sasl_mechanism": self.sasl_mechanism,
            "sasl_username": self.sasl_username,
            "sasl_password": self.sasl_password,
            "upstream_tls": bool(self.upstream_tls),
            "dummy_username": self.dummy_username,
            "dummy_password": self.dummy_password,
            "mode": self.mode,
            "allow_topics": list(self.allow_topics),
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "approval_webhook_url": self.approval_webhook_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KafkaProxyRule:
        return cls(
            id=str(data.get("id") or ""),
            host_alias=str(data.get("host_alias") or "kafka.internal"),
            listen_port=int(data.get("listen_port") or 9092),
            upstream_host=str(data["upstream_host"]),
            upstream_port=int(data.get("upstream_port") or 9092),
            sasl_mechanism=str(data.get("sasl_mechanism") or "SCRAM-SHA-256"),
            sasl_username=str(data.get("sasl_username") or ""),
            sasl_password=str(data.get("sasl_password") or ""),
            upstream_tls=(
                bool(data["upstream_tls"]) if data.get("upstream_tls") is not None else True
            ),
            dummy_username=str(data.get("dummy_username") or ""),
            dummy_password=str(data.get("dummy_password") or ""),
            mode=str(data.get("mode") or "read_only"),
            allow_topics=list(data.get("allow_topics") or []),
            approval_timeout_secs=(
                int(data["approval_timeout_secs"])
                if data.get("approval_timeout_secs") is not None
                else 300
            ),
            approval_hibernate_after_secs=(
                int(data["approval_hibernate_after_secs"])
                if data.get("approval_hibernate_after_secs") is not None
                else 0
            ),
            approval_webhook_url=str(data.get("approval_webhook_url") or ""),
        )


@dataclass(slots=True)
class DoomLoopGuard:
    enabled: bool = False
    max_spend_usd: float = 0.0
    max_input_tokens: int = 0
    max_output_tokens: int = 0
    max_repeated_errors: int = 0
    max_stalled_turns: int = 0
    action: str = "hibernate"
    webhook_url: str = ""
    freeze_debug_artifact: bool = False
    llm_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": bool(self.enabled),
            "max_spend_usd": float(self.max_spend_usd),
            "max_input_tokens": int(self.max_input_tokens),
            "max_output_tokens": int(self.max_output_tokens),
            "max_repeated_errors": int(self.max_repeated_errors),
            "max_stalled_turns": int(self.max_stalled_turns),
            "action": self.action,
            "freeze_debug_artifact": bool(self.freeze_debug_artifact),
        }
        if self.webhook_url:
            out["webhook_url"] = self.webhook_url
        if self.llm_domains:
            out["llm_domains"] = list(self.llm_domains)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DoomLoopGuard:
        return cls(
            enabled=bool(data.get("enabled", False)),
            max_spend_usd=float(data.get("max_spend_usd", 0.0) or 0.0),
            max_input_tokens=int(data.get("max_input_tokens", 0) or 0),
            max_output_tokens=int(data.get("max_output_tokens", 0) or 0),
            max_repeated_errors=int(data.get("max_repeated_errors", 0) or 0),
            max_stalled_turns=int(data.get("max_stalled_turns", 0) or 0),
            action=str(data.get("action") or "hibernate"),
            webhook_url=str(data.get("webhook_url") or ""),
            freeze_debug_artifact=bool(data.get("freeze_debug_artifact", False)),
            llm_domains=list(data.get("llm_domains") or []),
        )


@dataclass(slots=True)
class LlmModelUsage:
    model: str
    turns: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    estimated_spend_usd: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LlmModelUsage:
        return cls(
            model=str(data.get("model") or ""),
            turns=int(data.get("turns", 0) or 0),
            input_tokens=int(data.get("input_tokens", 0) or 0),
            output_tokens=int(data.get("output_tokens", 0) or 0),
            cache_read_tokens=int(data.get("cache_read_tokens", 0) or 0),
            estimated_spend_usd=float(data.get("estimated_spend_usd", 0.0) or 0.0),
        )


@dataclass(slots=True)
class DoomLoopStatus:
    enabled: bool = False
    triggered: bool = False
    triggered_reason: str | None = None
    triggered_at_unix: int | None = None
    estimated_spend_usd: float = 0.0
    group_estimated_spend_usd: float = 0.0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cache_read_tokens: int = 0
    consecutive_error_count: int = 0
    stalled_turns: int = 0
    turn_seq: int = 0
    action: str = "hibernate"
    handled_at_unix: int | None = None
    by_model: list[LlmModelUsage] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DoomLoopStatus:
        return cls(
            enabled=bool(data.get("enabled", False)),
            triggered=bool(data.get("triggered", False)),
            triggered_reason=data.get("triggered_reason"),
            triggered_at_unix=(
                int(data["triggered_at_unix"])
                if data.get("triggered_at_unix") is not None
                else None
            ),
            estimated_spend_usd=float(data.get("estimated_spend_usd", 0.0) or 0.0),
            group_estimated_spend_usd=float(data.get("group_estimated_spend_usd", 0.0) or 0.0),
            total_input_tokens=int(data.get("total_input_tokens", 0) or 0),
            total_output_tokens=int(data.get("total_output_tokens", 0) or 0),
            total_cache_read_tokens=int(data.get("total_cache_read_tokens", 0) or 0),
            consecutive_error_count=int(data.get("consecutive_error_count", 0) or 0),
            stalled_turns=int(data.get("stalled_turns", 0) or 0),
            turn_seq=int(data.get("turn_seq", 0) or 0),
            action=str(data.get("action") or "hibernate"),
            handled_at_unix=(
                int(data["handled_at_unix"])
                if data.get("handled_at_unix") is not None
                else None
            ),
            by_model=[
                LlmModelUsage.from_dict(m)
                for m in (data.get("by_model") or [])
                if isinstance(m, Mapping)
            ],
        )


@dataclass(slots=True)
class EgressDlpPolicy:
    enabled: bool = False
    action: str = "approval_hold"
    approval_timeout_secs: int = 0
    approval_hibernate_after_secs: int = 0
    detect_pii: bool = True
    canaries: list[str] = field(default_factory=list)
    exempt_domains: list[str] = field(default_factory=list)
    content_shingles: list[int] = field(default_factory=list)
    source_volume_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": bool(self.enabled),
            "action": self.action,
            "approval_timeout_secs": int(self.approval_timeout_secs),
            "approval_hibernate_after_secs": int(self.approval_hibernate_after_secs),
            "detect_pii": bool(self.detect_pii),
        }
        if self.canaries:
            out["canaries"] = list(self.canaries)
        if self.exempt_domains:
            out["exempt_domains"] = list(self.exempt_domains)
        if self.content_shingles:
            out["content_shingles"] = [int(s) for s in self.content_shingles]
        if self.source_volume_ids:
            out["source_volume_ids"] = list(self.source_volume_ids)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EgressDlpPolicy:
        return cls(
            enabled=bool(data.get("enabled", False)),
            action=str(data.get("action") or "approval_hold"),
            approval_timeout_secs=int(data.get("approval_timeout_secs", 0) or 0),
            approval_hibernate_after_secs=int(data.get("approval_hibernate_after_secs", 0) or 0),
            detect_pii=bool(data.get("detect_pii", True)),
            canaries=list(data.get("canaries") or []),
            exempt_domains=list(data.get("exempt_domains") or []),
            content_shingles=[int(s) for s in (data.get("content_shingles") or [])],
            source_volume_ids=list(data.get("source_volume_ids") or []),
        )


@dataclass(slots=True)
class DlpStatus:
    enabled: bool = False
    indexed_shingles: int = 0
    canary_count: int = 0
    tier1_blocks: int = 0
    tier2_blocks: int = 0
    approval_holds: int = 0
    last_blocked_reason: str | None = None
    last_blocked_unix: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DlpStatus:
        raw_ts = data.get("last_blocked_unix")
        return cls(
            enabled=bool(data.get("enabled", False)),
            indexed_shingles=int(data.get("indexed_shingles", 0) or 0),
            canary_count=int(data.get("canary_count", 0) or 0),
            tier1_blocks=int(data.get("tier1_blocks", 0) or 0),
            tier2_blocks=int(data.get("tier2_blocks", 0) or 0),
            approval_holds=int(data.get("approval_holds", 0) or 0),
            last_blocked_reason=data.get("last_blocked_reason"),
            last_blocked_unix=int(raw_ts) if raw_ts is not None else None,
        )


@dataclass(slots=True)
class EgressVcrPolicy:
    mode: str = "off"
    cassette_id: str = ""
    domains: list[str] = field(default_factory=list)
    on_miss: str = "fail"
    ignore_headers: list[str] = field(default_factory=list)
    max_entries: int = 256
    max_body_bytes: int = 524288

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "mode": self.mode,
            "domains": list(self.domains),
            "on_miss": self.on_miss,
            "max_entries": int(self.max_entries),
            "max_body_bytes": int(self.max_body_bytes),
        }
        if self.cassette_id:
            out["cassette_id"] = self.cassette_id
        if self.ignore_headers:
            out["ignore_headers"] = list(self.ignore_headers)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EgressVcrPolicy:
        return cls(
            mode=str(data.get("mode") or "off"),
            cassette_id=str(data.get("cassette_id") or ""),
            domains=list(data.get("domains") or []),
            on_miss=str(data.get("on_miss") or "fail"),
            ignore_headers=list(data.get("ignore_headers") or []),
            max_entries=int(data.get("max_entries", 256) or 256),
            max_body_bytes=int(data.get("max_body_bytes", 524288) or 524288),
        )


@dataclass(slots=True)
class VcrStatus:
    mode: str = "off"
    cassette_id: str = ""
    loaded_entries: int = 0
    recorded_entries: int = 0
    replay_hits: int = 0
    replay_misses: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VcrStatus:
        return cls(
            mode=str(data.get("mode") or "off"),
            cassette_id=str(data.get("cassette_id") or ""),
            loaded_entries=int(data.get("loaded_entries", 0) or 0),
            recorded_entries=int(data.get("recorded_entries", 0) or 0),
            replay_hits=int(data.get("replay_hits", 0) or 0),
            replay_misses=int(data.get("replay_misses", 0) or 0),
        )


@dataclass(slots=True)
class VcrEntry:
    seq: int = 0
    match_key: str = ""
    method: str = ""
    host: str = ""
    path: str = ""
    query: str = ""
    request_body_sha256: str = ""
    status_code: int = 200
    status_reason: str = ""
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    response_body_b64: str = ""
    recorded_at_unix: int = 0
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": int(self.seq),
            "match_key": self.match_key,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "query": self.query,
            "request_body_sha256": self.request_body_sha256,
            "status_code": int(self.status_code),
            "status_reason": self.status_reason,
            "response_headers": [[k, v] for k, v in self.response_headers],
            "response_body_b64": self.response_body_b64,
            "recorded_at_unix": int(self.recorded_at_unix),
            "latency_ms": int(self.latency_ms),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VcrEntry:
        raw_headers = data.get("response_headers") or []
        parsed_headers: list[tuple[str, str]] = []
        for item in raw_headers:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                parsed_headers.append((str(item[0]), str(item[1])))
        return cls(
            seq=int(data.get("seq", 0) or 0),
            match_key=str(data.get("match_key") or ""),
            method=str(data.get("method") or ""),
            host=str(data.get("host") or ""),
            path=str(data.get("path") or ""),
            query=str(data.get("query") or ""),
            request_body_sha256=str(data.get("request_body_sha256") or ""),
            status_code=int(data.get("status_code", 200) or 0),
            status_reason=str(data.get("status_reason") or ""),
            response_headers=parsed_headers,
            response_body_b64=str(data.get("response_body_b64") or ""),
            recorded_at_unix=int(data.get("recorded_at_unix", 0) or 0),
            latency_ms=int(data.get("latency_ms", 0) or 0),
        )


@dataclass(slots=True)
class UpstreamProxyConfig:
    url: str
    username: str = ""
    password: str = ""
    auth_secret_ref: str | None = None
    bypass_domains: list[str] = field(default_factory=list)
    attach_sandbox_id_header: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"url": self.url}
        if self.username:
            out["username"] = self.username
        if self.password:
            out["password"] = self.password
        if self.auth_secret_ref:
            out["auth_secret_ref"] = self.auth_secret_ref
        if self.bypass_domains:
            out["bypass_domains"] = list(self.bypass_domains)
        if self.attach_sandbox_id_header:
            out["attach_sandbox_id_header"] = True
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UpstreamProxyConfig:
        return cls(
            url=str(data.get("url", "")),
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
            auth_secret_ref=data.get("auth_secret_ref"),
            bypass_domains=list(data.get("bypass_domains") or []),
            attach_sandbox_id_header=bool(data.get("attach_sandbox_id_header", False)),
        )


@dataclass(slots=True)
class NetworkPolicy:
    outbound: str = "open"
    inbound: str = "ring0-only"
    allow_domains: list[str] = field(default_factory=list)
    observe_l7_domains: list[str] = field(default_factory=list)
    credentials: list[CredentialRule] = field(default_factory=list)
    l7_rules: list[L7Rule] = field(default_factory=list)
    budgets: list[BudgetRule] = field(default_factory=list)
    approvals: list[ApprovalRule] = field(default_factory=list)
    git_rules: list[GitPushRule] = field(default_factory=list)
    postgres_rules: list[PostgresProxyRule] = field(default_factory=list)
    ssh_rules: list[SshProxyRule] = field(default_factory=list)
    redis_rules: list[RedisProxyRule] = field(default_factory=list)
    mysql_rules: list[MySqlProxyRule] = field(default_factory=list)
    mongo_rules: list[MongoProxyRule] = field(default_factory=list)
    kafka_rules: list[KafkaProxyRule] = field(default_factory=list)
    budget_group_id: str | None = None
    learn_window_secs: int | None = None
    learn_started_unix: int | None = None
    learn_until_unix: int | None = None
    auto_locked_unix: int | None = None
    observed_domains: list[str] = field(default_factory=list)
    doom_loop_guard: DoomLoopGuard | Mapping[str, Any] | None = None
    vcr: EgressVcrPolicy | Mapping[str, Any] | None = None
    dlp: EgressDlpPolicy | Mapping[str, Any] | None = None
    upstream_proxy: UpstreamProxyConfig | Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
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
        if self.l7_rules:
            out["l7_rules"] = [
                r.to_dict() if isinstance(r, L7Rule) else dict(r) for r in self.l7_rules
            ]
        if self.observe_l7_domains:
            out["observe_l7_domains"] = list(self.observe_l7_domains)
        if self.git_rules:
            out["git_rules"] = [
                g.to_dict() if isinstance(g, GitPushRule) else dict(g) for g in self.git_rules
            ]
        if self.postgres_rules:
            out["postgres_rules"] = [
                p.to_dict() if isinstance(p, PostgresProxyRule) else dict(p)
                for p in self.postgres_rules
            ]
        if self.ssh_rules:
            out["ssh_rules"] = [
                s.to_dict() if isinstance(s, SshProxyRule) else dict(s)
                for s in self.ssh_rules
            ]
        if self.redis_rules:
            out["redis_rules"] = [
                r.to_dict() if isinstance(r, RedisProxyRule) else dict(r)
                for r in self.redis_rules
            ]
        if self.mysql_rules:
            out["mysql_rules"] = [
                m.to_dict() if isinstance(m, MySqlProxyRule) else dict(m)
                for m in self.mysql_rules
            ]
        if self.mongo_rules:
            out["mongo_rules"] = [
                m.to_dict() if isinstance(m, MongoProxyRule) else dict(m)
                for m in self.mongo_rules
            ]
        if self.kafka_rules:
            out["kafka_rules"] = [
                k.to_dict() if isinstance(k, KafkaProxyRule) else dict(k)
                for k in self.kafka_rules
            ]
        if self.budget_group_id is not None:
            out["budget_group_id"] = self.budget_group_id
        if self.learn_window_secs is not None:
            out["learn_window_secs"] = int(self.learn_window_secs)
        if self.doom_loop_guard is not None:
            out["doom_loop_guard"] = (
                self.doom_loop_guard.to_dict()
                if isinstance(self.doom_loop_guard, DoomLoopGuard)
                else dict(self.doom_loop_guard)
            )
        if self.vcr is not None:
            out["vcr"] = (
                self.vcr.to_dict()
                if isinstance(self.vcr, EgressVcrPolicy)
                else dict(self.vcr)
            )
        if self.dlp is not None:
            out["dlp"] = (
                self.dlp.to_dict()
                if isinstance(self.dlp, EgressDlpPolicy)
                else dict(self.dlp)
            )
        if self.upstream_proxy is not None:
            out["upstream_proxy"] = (
                self.upstream_proxy.to_dict()
                if isinstance(self.upstream_proxy, UpstreamProxyConfig)
                else dict(self.upstream_proxy)
            )
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NetworkPolicy:
        raw_dl = data.get("doom_loop_guard")
        raw_vcr = data.get("vcr")
        raw_dlp = data.get("dlp")
        raw_upstream = data.get("upstream_proxy")
        return cls(
            outbound=str(data.get("outbound", "open")),
            inbound=str(data.get("inbound", "ring0-only")),
            allow_domains=list(data.get("allow_domains") or []),
            observe_l7_domains=[str(d) for d in (data.get("observe_l7_domains") or [])],
            credentials=[CredentialRule.from_dict(c) for c in (data.get("credentials") or [])],
            l7_rules=[L7Rule.from_dict(r) for r in (data.get("l7_rules") or [])],
            budgets=[BudgetRule.from_dict(b) for b in (data.get("budgets") or [])],
            approvals=[ApprovalRule.from_dict(a) for a in (data.get("approvals") or [])],
            git_rules=[GitPushRule.from_dict(g) for g in (data.get("git_rules") or [])],
            postgres_rules=[
                PostgresProxyRule.from_dict(p) for p in (data.get("postgres_rules") or [])
            ],
            ssh_rules=[
                SshProxyRule.from_dict(s) for s in (data.get("ssh_rules") or [])
            ],
            redis_rules=[
                RedisProxyRule.from_dict(r) for r in (data.get("redis_rules") or [])
            ],
            mysql_rules=[
                MySqlProxyRule.from_dict(m) for m in (data.get("mysql_rules") or [])
            ],
            mongo_rules=[
                MongoProxyRule.from_dict(m) for m in (data.get("mongo_rules") or [])
            ],
            kafka_rules=[
                KafkaProxyRule.from_dict(k) for k in (data.get("kafka_rules") or [])
            ],
            budget_group_id=data.get("budget_group_id"),
            learn_window_secs=(
                int(data["learn_window_secs"]) if data.get("learn_window_secs") is not None else None
            ),
            learn_started_unix=(
                int(data["learn_started_unix"])
                if data.get("learn_started_unix") is not None
                else None
            ),
            learn_until_unix=(
                int(data["learn_until_unix"]) if data.get("learn_until_unix") is not None else None
            ),
            auto_locked_unix=(
                int(data["auto_locked_unix"]) if data.get("auto_locked_unix") is not None else None
            ),
            observed_domains=list(data.get("observed_domains") or []),
            doom_loop_guard=DoomLoopGuard.from_dict(raw_dl) if isinstance(raw_dl, Mapping) else None,
            vcr=EgressVcrPolicy.from_dict(raw_vcr) if isinstance(raw_vcr, Mapping) else None,
            dlp=EgressDlpPolicy.from_dict(raw_dlp) if isinstance(raw_dlp, Mapping) else None,
            upstream_proxy=(
                UpstreamProxyConfig.from_dict(raw_upstream)
                if isinstance(raw_upstream, Mapping)
                else None
            ),
        )


@dataclass(slots=True)
class SandboxSecretAttachSpec:
    """Attach an org vault secret server-side at sandbox creation."""

    name: str
    env: str | None = None
    header: str | None = None
    domains: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name}
        if self.env is not None:
            out["env"] = self.env
        if self.header is not None:
            out["header"] = self.header
        if self.domains is not None:
            out["domains"] = list(self.domains)
        return out


@dataclass(slots=True)
class VolumeMountSpec:
    volume: str
    mount_path: str
    revision: str | None = None
    read_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "volume": self.volume,
            "mount_path": self.mount_path,
            "read_only": bool(self.read_only),
        }
        if self.revision is not None:
            out["revision"] = self.revision
        return out


@dataclass(slots=True)
class SandboxAttachedVolume:
    volume_id: str
    volume_slug: str
    revision: str
    mount_path: str
    read_only: bool
    volume_index: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxAttachedVolume:
        return cls(
            volume_id=str(data.get("volume_id", "")),
            volume_slug=str(data.get("volume_slug", "")),
            revision=str(data.get("revision", "")),
            mount_path=str(data.get("mount_path", "")),
            read_only=bool(data.get("read_only", False)),
            volume_index=int(data.get("volume_index", 0)),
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
class WsTicketResult:
    ticket: str
    expires_in_secs: int
    ws_url: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WsTicketResult:
        return cls(
            ticket=str(data.get("ticket", "")),
            expires_in_secs=int(data.get("expires_in_secs", 0)),
            ws_url=str(data.get("ws_url", "")),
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
    ssh_endpoint: str | None = None
    ttl_action: str = "stop"
    pre_hibernate_grace_secs: int = 0
    pre_delete_grace_secs: int = 0
    cost_usd: float = 0.0
    network_policy: NetworkPolicy | None = None
    vlan_id: str | None = None
    vlan_slug: str | None = None
    vlan_ip: str | None = None
    internal_dns: str | None = None
    attached_volumes: list[SandboxAttachedVolume] = field(default_factory=list)
    rewind_buffer_size: int = 0
    auto_checkpoint_on_exec: bool = False
    doom_loop_status: DoomLoopStatus | None = None
    deletion_protection: bool = False
    max_compute_cost_usd: float | None = None
    compute_cost_action: str | None = None
    keep_awake_until_unix: int | None = None
    termination_reason: str | None = None
    boot_failure_tail: str | None = None
    ephemeral: bool = False
    external_id: str | None = None
    ttl_warning_secs: int | None = None
    sleep_ttl_secs: int | None = None
    sleep_expires_at_unix: int | None = None
    labels: dict[str, str] = field(default_factory=dict)
    preview_ports: list[PreviewPortView] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Sandbox:
        raw_pol = data.get("network_policy")
        pol = NetworkPolicy.from_dict(raw_pol) if isinstance(raw_pol, Mapping) else None
        raw_dl = data.get("doom_loop_status")
        dl_status = DoomLoopStatus.from_dict(raw_dl) if isinstance(raw_dl, Mapping) else None
        raw_cap = data.get("max_compute_cost_usd")
        raw_ka = data.get("keep_awake_until_unix")
        raw_labels = data.get("labels")
        labels = (
            {str(k): str(v) for k, v in raw_labels.items()}
            if isinstance(raw_labels, Mapping)
            else {}
        )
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
            ssh_endpoint=(
                str(data["ssh_endpoint"]) if data.get("ssh_endpoint") is not None else None
            ),
            preview_base_url=str(data.get("preview_base_url", "")),
            idle_hibernate_secs=int(data.get("idle_hibernate_secs", 0)),
            hard_ttl_secs=int(data.get("hard_ttl_secs", 86400)),
            ttl_action=str(data.get("ttl_action", "stop")),
            pre_hibernate_grace_secs=int(data.get("pre_hibernate_grace_secs", 0) or 0),
            pre_delete_grace_secs=int(data.get("pre_delete_grace_secs", 0) or 0),
            cost_usd=float(data.get("cost_usd", 0.0) or 0.0),
            network_policy=pol,
            vlan_id=data.get("vlan_id"),
            vlan_slug=data.get("vlan_slug"),
            vlan_ip=data.get("vlan_ip"),
            internal_dns=data.get("internal_dns"),
            attached_volumes=[
                SandboxAttachedVolume.from_dict(v) for v in (data.get("attached_volumes") or [])
            ],
            rewind_buffer_size=int(data.get("rewind_buffer_size", 0) or 0),
            auto_checkpoint_on_exec=bool(data.get("auto_checkpoint_on_exec", False)),
            doom_loop_status=dl_status,
            deletion_protection=bool(data.get("deletion_protection", False)),
            max_compute_cost_usd=float(raw_cap) if raw_cap is not None else None,
            compute_cost_action=data.get("compute_cost_action"),
            keep_awake_until_unix=int(raw_ka) if raw_ka is not None else None,
            termination_reason=data.get("termination_reason"),
            boot_failure_tail=data.get("boot_failure_tail"),
            ephemeral=bool(data.get("ephemeral", False)),
            external_id=data.get("external_id"),
            ttl_warning_secs=(
                int(data["ttl_warning_secs"])
                if data.get("ttl_warning_secs") is not None
                else None
            ),
            sleep_ttl_secs=(
                int(data["sleep_ttl_secs"])
                if data.get("sleep_ttl_secs") is not None
                else None
            ),
            sleep_expires_at_unix=(
                int(data["sleep_expires_at_unix"])
                if data.get("sleep_expires_at_unix") is not None
                else None
            ),
            labels=labels,
            preview_ports=[
                PreviewPortView.from_dict(p) for p in (data.get("preview_ports") or [])
            ],
            last_state_change_unix=int(data.get("last_state_change_unix", 0)),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class ProcessMetric:
    pid: int
    name: str
    cpu_pct: float
    ram_mb: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcessMetric:
        return cls(
            pid=int(data.get("pid", 0)),
            name=str(data.get("name", "")),
            cpu_pct=float(data.get("cpu_pct", 0.0)),
            ram_mb=float(data.get("ram_mb", 0.0)),
        )


@dataclass(slots=True)
class SandboxMetricPoint:
    ts: int
    cpu_pct: float
    ram_used_mib: float
    ram_total_mib: float
    disk_used_gib: float
    disk_total_gib: float
    io_read_kbps: float
    io_write_kbps: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxMetricPoint:
        return cls(
            ts=int(data.get("ts", data.get("sampled_at", 0))),
            cpu_pct=float(data.get("cpu_pct", 0.0)),
            ram_used_mib=float(data.get("ram_used_mib", 0.0)),
            ram_total_mib=float(data.get("ram_total_mib", 0.0)),
            disk_used_gib=float(data.get("disk_used_gib", 0.0)),
            disk_total_gib=float(data.get("disk_total_gib", 0.0)),
            io_read_kbps=float(data.get("io_read_kbps", 0.0)),
            io_write_kbps=float(data.get("io_write_kbps", 0.0)),
        )


@dataclass(slots=True)
class SandboxMetricsResult:
    sandbox_id: str
    range: str
    points: list[SandboxMetricPoint] = field(default_factory=list)
    top_processes: list[ProcessMetric] = field(default_factory=list)
    latest: dict[str, Any] | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxMetricsResult:
        raw_latest = data.get("latest")
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            range=str(data.get("range", "1h")),
            points=[SandboxMetricPoint.from_dict(p) for p in (data.get("points") or [])],
            top_processes=[ProcessMetric.from_dict(p) for p in (data.get("top_processes") or [])],
            latest=dict(raw_latest) if isinstance(raw_latest, Mapping) else None,
        )


@dataclass(slots=True)
class ResourceTelemetrySummary:
    sample_count: int = 0
    sample_duration_secs: int = 0
    avg_cpu_pct: float = 0.0
    p95_cpu_pct: float = 0.0
    peak_cpu_pct: float = 0.0
    avg_ram_mib: float = 0.0
    p95_ram_mib: float = 0.0
    peak_ram_mib: float = 0.0
    ram_total_mib: float = 0.0
    p95_ram_pct: float = 0.0
    peak_ram_pct: float = 0.0
    oom_kills: int = 0
    first_sampled_at: int | None = None
    last_sampled_at: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResourceTelemetrySummary:
        return cls(
            sample_count=int(data.get("sample_count", 0)),
            sample_duration_secs=int(data.get("sample_duration_secs", 0)),
            avg_cpu_pct=float(data.get("avg_cpu_pct", 0.0)),
            p95_cpu_pct=float(data.get("p95_cpu_pct", 0.0)),
            peak_cpu_pct=float(data.get("peak_cpu_pct", 0.0)),
            avg_ram_mib=float(data.get("avg_ram_mib", 0.0)),
            p95_ram_mib=float(data.get("p95_ram_mib", 0.0)),
            peak_ram_mib=float(data.get("peak_ram_mib", 0.0)),
            ram_total_mib=float(data.get("ram_total_mib", 0.0)),
            p95_ram_pct=float(data.get("p95_ram_pct", 0.0)),
            peak_ram_pct=float(data.get("peak_ram_pct", 0.0)),
            oom_kills=int(data.get("oom_kills", 0)),
            first_sampled_at=int(data["first_sampled_at"]) if data.get("first_sampled_at") is not None else None,
            last_sampled_at=int(data["last_sampled_at"]) if data.get("last_sampled_at") is not None else None,
        )


@dataclass(slots=True)
class RightSizingTierSpec:
    size: str = "default"
    vcpus: int = 0
    memory_mib: int = 0
    disk_gib: int = 0
    hourly_usd: float = 0.0
    monthly_usd: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RightSizingTierSpec:
        return cls(
            size=str(data.get("size", "default")),
            vcpus=int(data.get("vcpus", 0)),
            memory_mib=int(data.get("memory_mib", 0)),
            disk_gib=int(data.get("disk_gib", 0)),
            hourly_usd=float(data.get("hourly_usd", 0.0)),
            monthly_usd=float(data.get("monthly_usd", 0.0)),
        )


@dataclass(slots=True)
class RightSizingResizeAction:
    method: str = "PATCH"
    path: str = ""
    target_size: str = "default"
    cli_command: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RightSizingResizeAction:
        return cls(
            method=str(data.get("method", "PATCH")),
            path=str(data.get("path", "")),
            target_size=str(data.get("target_size", "default")),
            cli_command=str(data.get("cli_command", "")),
        )


@dataclass(slots=True)
class RightSizingAdvice:
    target_kind: str
    target_id: str
    recommendation: str
    confidence: str
    current_size: str
    recommended_size: str
    current_spec: RightSizingTierSpec
    recommended_spec: RightSizingTierSpec
    plan_allows_recommended: bool
    min_samples_required: int
    telemetry: ResourceTelemetrySummary
    estimated_hourly_savings_usd: float
    estimated_monthly_savings_usd: float
    estimated_hourly_cost_delta_usd: float
    estimated_monthly_cost_delta_usd: float
    savings_pct: float
    vcpu_delta: int
    memory_mib_delta: int
    reasons: list[str] = field(default_factory=list)
    range: str | None = None
    per_job_estimated_savings_usd: float | None = None
    resize_action: RightSizingResizeAction | None = None
    gha_label_hint: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RightSizingAdvice:
        raw_action = data.get("resize_action")
        raw_per_job = data.get("per_job_estimated_savings_usd")
        return cls(
            target_kind=str(data.get("target_kind", "")),
            target_id=str(data.get("target_id", "")),
            range=str(data["range"]) if data.get("range") is not None else None,
            recommendation=str(data.get("recommendation", "insufficient_data")),
            confidence=str(data.get("confidence", "low")),
            current_size=str(data.get("current_size", "default")),
            recommended_size=str(data.get("recommended_size", "default")),
            current_spec=RightSizingTierSpec.from_dict(data.get("current_spec") or {}),
            recommended_spec=RightSizingTierSpec.from_dict(data.get("recommended_spec") or {}),
            plan_allows_recommended=bool(data.get("plan_allows_recommended", True)),
            min_samples_required=int(data.get("min_samples_required", 3)),
            telemetry=ResourceTelemetrySummary.from_dict(data.get("telemetry") or {}),
            estimated_hourly_savings_usd=float(data.get("estimated_hourly_savings_usd", 0.0)),
            estimated_monthly_savings_usd=float(data.get("estimated_monthly_savings_usd", 0.0)),
            estimated_hourly_cost_delta_usd=float(data.get("estimated_hourly_cost_delta_usd", 0.0)),
            estimated_monthly_cost_delta_usd=float(data.get("estimated_monthly_cost_delta_usd", 0.0)),
            savings_pct=float(data.get("savings_pct", 0.0)),
            vcpu_delta=int(data.get("vcpu_delta", 0)),
            memory_mib_delta=int(data.get("memory_mib_delta", 0)),
            per_job_estimated_savings_usd=float(raw_per_job) if raw_per_job is not None else None,
            reasons=[str(r) for r in (data.get("reasons") or [])],
            resize_action=(
                RightSizingResizeAction.from_dict(raw_action)
                if isinstance(raw_action, Mapping)
                else None
            ),
            gha_label_hint=(
                str(data["gha_label_hint"]) if data.get("gha_label_hint") is not None else None
            ),
        )


@dataclass(slots=True)
class GhaJobVerificationInfo:
    repo_full_name: str = ""
    github_job_id: int = 0
    github_run_id: int | None = None
    head_sha: str | None = None
    head_branch: str | None = None
    github_html_url: str | None = None
    rerun_failed_jobs_api_path: str | None = None
    rerun_failed_jobs_cli_hint: str | None = None
    poll_job_api_path: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GhaJobVerificationInfo:
        return cls(
            repo_full_name=str(data.get("repo_full_name", "")),
            github_job_id=int(data.get("github_job_id", 0)),
            github_run_id=int(data["github_run_id"]) if data.get("github_run_id") is not None else None,
            head_sha=str(data["head_sha"]) if data.get("head_sha") is not None else None,
            head_branch=str(data["head_branch"]) if data.get("head_branch") is not None else None,
            github_html_url=str(data["github_html_url"]) if data.get("github_html_url") is not None else None,
            rerun_failed_jobs_api_path=(
                str(data["rerun_failed_jobs_api_path"])
                if data.get("rerun_failed_jobs_api_path") is not None
                else None
            ),
            rerun_failed_jobs_cli_hint=(
                str(data["rerun_failed_jobs_cli_hint"])
                if data.get("rerun_failed_jobs_cli_hint") is not None
                else None
            ),
            poll_job_api_path=str(data.get("poll_job_api_path", "")),
        )


@dataclass(slots=True)
class DebugGhaJobResult:
    sandbox: Sandbox
    sandboxes: list[Sandbox]
    job_id: str
    github_job_id: int
    repo_full_name: str
    size: str
    ttl_secs: int
    race_count: int
    secret_free: bool
    debug_metadata_path: str
    repro_script_path: str
    verification: GhaJobVerificationInfo
    github_run_id: int | None = None
    head_sha: str | None = None
    head_branch: str | None = None
    workflow_name: str | None = None
    job_name: str | None = None
    snapshot_used: str | None = None
    debug_artifact_id: str | None = None
    debug_receipt_id: str | None = None
    ssh_command: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DebugGhaJobResult:
        primary = Sandbox.from_dict(data.get("sandbox") or {})
        raw_list = data.get("sandboxes")
        sandboxes = (
            [Sandbox.from_dict(s) for s in raw_list if isinstance(s, Mapping)]
            if isinstance(raw_list, list)
            else [primary]
        )
        return cls(
            sandbox=primary,
            sandboxes=sandboxes,
            job_id=str(data.get("job_id", "")),
            github_job_id=int(data.get("github_job_id", 0)),
            github_run_id=int(data["github_run_id"]) if data.get("github_run_id") is not None else None,
            repo_full_name=str(data.get("repo_full_name", "")),
            head_sha=str(data["head_sha"]) if data.get("head_sha") is not None else None,
            head_branch=str(data["head_branch"]) if data.get("head_branch") is not None else None,
            workflow_name=str(data["workflow_name"]) if data.get("workflow_name") is not None else None,
            job_name=str(data["job_name"]) if data.get("job_name") is not None else None,
            size=str(data.get("size", "default")),
            ttl_secs=int(data.get("ttl_secs", 14400)),
            race_count=int(data.get("race_count", len(sandboxes))),
            secret_free=bool(data.get("secret_free", True)),
            snapshot_used=str(data["snapshot_used"]) if data.get("snapshot_used") is not None else None,
            debug_artifact_id=(
                str(data["debug_artifact_id"]) if data.get("debug_artifact_id") is not None else None
            ),
            debug_receipt_id=(
                str(data["debug_receipt_id"]) if data.get("debug_receipt_id") is not None else None
            ),
            debug_metadata_path=str(data.get("debug_metadata_path", "/root/.ring0-ci-debug.json")),
            repro_script_path=str(data.get("repro_script_path", "/root/ring0-ci-repro.sh")),
            ssh_command=str(data["ssh_command"]) if data.get("ssh_command") is not None else None,
            verification=GhaJobVerificationInfo.from_dict(data.get("verification") or {}),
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
    freeze_on_failure: bool = False
    freeze_ttl_hours: int = 48
    debug_receipt_id: str | None = None
    debug_artifact_id: str | None = None
    callback_url: str | None = None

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
            freeze_on_failure=bool(data.get("freeze_on_failure", False)),
            freeze_ttl_hours=int(data.get("freeze_ttl_hours", 48) or 48),
            debug_receipt_id=data.get("debug_receipt_id"),
            debug_artifact_id=data.get("debug_artifact_id"),
            callback_url=data.get("callback_url"),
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
class PreviewPortPolicyInput:
    port: int
    auth_mode: str = "private"
    password: str | None = None
    key: str | None = None
    rotate_key: bool = False
    webhook_signature_header: str | None = None
    webhook_signature_prefix: str | None = None
    webhook_secret_ref: str | None = None
    label: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "port": self.port,
            "auth_mode": self.auth_mode,
        }
        if self.password is not None:
            payload["password"] = self.password
        if self.key is not None:
            payload["key"] = self.key
        if self.rotate_key:
            payload["rotate_key"] = True
        if self.webhook_signature_header is not None:
            payload["webhook_signature_header"] = self.webhook_signature_header
        if self.webhook_signature_prefix is not None:
            payload["webhook_signature_prefix"] = self.webhook_signature_prefix
        if self.webhook_secret_ref is not None:
            payload["webhook_secret_ref"] = self.webhook_secret_ref
        if self.label is not None:
            payload["label"] = self.label
        return payload


@dataclass(slots=True)
class PreviewPortView:
    port: int
    auth_mode: str
    preview_url: str
    has_password: bool = False
    has_key: bool = False
    key_prefix: str | None = None
    webhook_signature_header: str | None = None
    webhook_signature_prefix: str | None = None
    webhook_secret_ref: str | None = None
    label: str | None = None
    updated_at_unix: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreviewPortView:
        return cls(
            port=int(data.get("port", 0)),
            auth_mode=str(data.get("auth_mode", "private")),
            preview_url=str(data.get("preview_url", "")),
            has_password=bool(data.get("has_password", False)),
            has_key=bool(data.get("has_key", False)),
            key_prefix=data.get("key_prefix"),
            webhook_signature_header=data.get("webhook_signature_header"),
            webhook_signature_prefix=data.get("webhook_signature_prefix"),
            webhook_secret_ref=data.get("webhook_secret_ref"),
            label=data.get("label"),
            updated_at_unix=int(data.get("updated_at_unix", 0) or 0),
        )


@dataclass(slots=True)
class CreatedPreviewPortKey:
    port: int
    key: str
    key_prefix: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CreatedPreviewPortKey:
        return cls(
            port=int(data.get("port", 0)),
            key=str(data.get("key", "")),
            key_prefix=str(data.get("key_prefix", "")),
        )


@dataclass(slots=True)
class PreviewPortsResult:
    sandbox_id: str
    preview_ports: list[PreviewPortView] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreviewPortsResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            preview_ports=[
                PreviewPortView.from_dict(p) for p in (data.get("preview_ports") or [])
            ],
        )


@dataclass(slots=True)
class SetPreviewPortsResult:
    sandbox_id: str
    preview_ports: list[PreviewPortView] = field(default_factory=list)
    created_keys: list[CreatedPreviewPortKey] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SetPreviewPortsResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            preview_ports=[
                PreviewPortView.from_dict(p) for p in (data.get("preview_ports") or [])
            ],
            created_keys=[
                CreatedPreviewPortKey.from_dict(k) for k in (data.get("created_keys") or [])
            ],
        )


@dataclass(slots=True)
class DeletePreviewPortResult:
    sandbox_id: str
    deleted_port: int
    preview_ports: list[PreviewPortView] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeletePreviewPortResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            deleted_port=int(data.get("deleted_port", 0)),
            preview_ports=[
                PreviewPortView.from_dict(p) for p in (data.get("preview_ports") or [])
            ],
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
    rebooted: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WakeResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            wake_ms=int(data.get("wake_ms", 0)),
            generation=int(data.get("generation", 1)),
            rebooted=bool(data.get("rebooted", False)),
        )


@dataclass(slots=True)
class KeepAwakeLease:
    sandbox_id: str
    active: bool
    remaining_secs: int
    keep_awake_until_unix: int | None = None
    duration_secs: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeepAwakeLease:
        raw_until = data.get("keep_awake_until_unix")
        raw_dur = data.get("duration_secs")
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            active=bool(data.get("active", False)),
            remaining_secs=int(data.get("remaining_secs", 0) or 0),
            keep_awake_until_unix=int(raw_until) if raw_until is not None else None,
            duration_secs=int(raw_dur) if raw_dur is not None else None,
        )


@dataclass(slots=True)
class SandboxTimelineEvent:
    id: str
    sandbox_id: str
    event_type: str
    state: str
    cost_nanodollars: int
    cost_usd: float
    billed_running_secs: int
    ts_unix: int
    created_at: str
    org_id: str | None = None
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxTimelineEvent:
        raw_details = data.get("details")
        return cls(
            id=str(data.get("id", "")),
            org_id=data.get("org_id"),
            sandbox_id=str(data.get("sandbox_id", "")),
            event_type=str(data.get("event_type", "")),
            state=str(data.get("state", "")),
            reason=data.get("reason"),
            cost_nanodollars=int(data.get("cost_nanodollars", 0) or 0),
            cost_usd=float(data.get("cost_usd", 0.0) or 0.0),
            billed_running_secs=int(data.get("billed_running_secs", 0) or 0),
            details=dict(raw_details) if isinstance(raw_details, Mapping) else {},
            ts_unix=int(data.get("ts_unix", 0) or 0),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class SandboxTimelineResult:
    sandbox_id: str
    events: list[SandboxTimelineEvent]
    total: int
    limit: int
    has_more: bool
    termination_reason: str | None = None
    boot_failure_tail: str | None = None
    next_cursor: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxTimelineResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            termination_reason=data.get("termination_reason"),
            boot_failure_tail=data.get("boot_failure_tail"),
            events=[SandboxTimelineEvent.from_dict(e) for e in (data.get("events") or [])],
            total=int(data.get("total", 0) or 0),
            limit=int(data.get("limit", 50) or 50),
            has_more=bool(data.get("has_more", False)),
            next_cursor=data.get("next_cursor"),
        )


@dataclass(slots=True)
class DocsAskResultItem:
    title: str
    section: str
    score: float
    snippet: str
    canonical_url: str
    markdown_url: str
    source: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DocsAskResultItem:
        return cls(
            title=str(data.get("title", "")),
            section=str(data.get("section", "")),
            score=float(data.get("score", 0.0) or 0.0),
            snippet=str(data.get("snippet", "")),
            canonical_url=str(data.get("canonical_url", "")),
            markdown_url=str(data.get("markdown_url", "")),
            source=str(data.get("source", "")),
        )


@dataclass(slots=True)
class DocsAskResult:
    query: str
    answer: str
    results: list[DocsAskResultItem]
    index_sections: int
    llms_full_url: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DocsAskResult:
        return cls(
            query=str(data.get("query", "")),
            answer=str(data.get("answer", "")),
            results=[DocsAskResultItem.from_dict(r) for r in (data.get("results") or [])],
            index_sections=int(data.get("index_sections", 0) or 0),
            llms_full_url=str(data.get("llms_full_url", "")),
        )


@dataclass(slots=True)
class StopResult:
    sandbox: Sandbox
    snapshot_id: str
    destroyed: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StopResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            snapshot_id=str(data.get("snapshot_id", "")),
            destroyed=bool(data.get("destroyed", False)),
        )


@dataclass(slots=True)
class ResizeResult:
    sandbox: Sandbox
    previous_size: str
    size: str
    vcpus: int
    memory_mib: int
    disk_gib: int
    resized_live: bool
    restarted: bool
    disk_expanded: bool
    detail: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResizeResult:
        return cls(
            sandbox=Sandbox.from_dict(data["sandbox"]),
            previous_size=str(data.get("previous_size", "")),
            size=str(data.get("size", "")),
            vcpus=int(data.get("vcpus", 0)),
            memory_mib=int(data.get("memory_mib", 0)),
            disk_gib=int(data.get("disk_gib", 0)),
            resized_live=bool(data.get("resized_live", False)),
            restarted=bool(data.get("restarted", False)),
            disk_expanded=bool(data.get("disk_expanded", False)),
            detail=str(data.get("detail", "")),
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
class UserPasskey:
    id: str
    user_id: str
    org_id: str
    credential_id: str
    label: str
    algorithm: str
    sign_count: int
    created_at: str
    last_used_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UserPasskey:
        return cls(
            id=str(data["id"]),
            user_id=str(data.get("user_id", "")),
            org_id=str(data.get("org_id", "")),
            credential_id=str(data.get("credential_id", "")),
            label=str(data.get("label", "")),
            algorithm=str(data.get("algorithm", "")),
            sign_count=int(data.get("sign_count", 0)),
            created_at=str(data.get("created_at", "")),
            last_used_at=data.get("last_used_at"),
        )


@dataclass(slots=True)
class ApprovalLease:
    lease_id: str
    sandbox_id: str
    org_id: str
    rule_id: str
    host: str
    method: str
    path_prefix: str
    duration_secs: int
    created_at: str
    expires_at: str
    granted_by: str
    passkey_verified: bool
    active: bool
    remaining_secs: int
    passkey_id: str | None = None
    approval_id: str | None = None
    revoked_at: str | None = None
    revoked_by: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApprovalLease:
        return cls(
            lease_id=str(data["lease_id"]),
            sandbox_id=str(data.get("sandbox_id", "")),
            org_id=str(data.get("org_id", "")),
            rule_id=str(data.get("rule_id", "")),
            host=str(data.get("host", "")),
            method=str(data.get("method", "")),
            path_prefix=str(data.get("path_prefix", "/")),
            duration_secs=int(data.get("duration_secs", 0)),
            created_at=str(data.get("created_at", "")),
            expires_at=str(data.get("expires_at", "")),
            granted_by=str(data.get("granted_by", "")),
            passkey_verified=bool(data.get("passkey_verified", False)),
            passkey_id=data.get("passkey_id"),
            approval_id=data.get("approval_id"),
            revoked_at=data.get("revoked_at"),
            revoked_by=data.get("revoked_by"),
            active=bool(data.get("active", False)),
            remaining_secs=int(data.get("remaining_secs", 0)),
        )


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
    hibernate_after_secs: int = 0
    hibernated: bool = False
    require_passkey: bool = False
    allowed_lease_durations: list[str] = field(default_factory=list)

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
            hibernate_after_secs=int(data.get("hibernate_after_secs", 0)),
            hibernated=bool(data.get("hibernated", False)),
            require_passkey=bool(data.get("require_passkey", False)),
            allowed_lease_durations=list(data.get("allowed_lease_durations") or []),
        )


@dataclass(slots=True)
class ResolveApprovalResult:
    resolved: bool
    approval_id: str
    approved: bool
    woke_sandbox: bool = False
    wake_ms: int | None = None
    passkey_verified: bool = False
    passkey_id: str | None = None
    lease_duration: str = "single"
    lease: ApprovalLease | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResolveApprovalResult:
        raw_lease = data.get("lease")
        return cls(
            resolved=bool(data.get("resolved", False)),
            approval_id=str(data.get("approval_id", "")),
            approved=bool(data.get("approved", False)),
            woke_sandbox=bool(data.get("woke_sandbox", False)),
            wake_ms=int(data["wake_ms"]) if data.get("wake_ms") is not None else None,
            passkey_verified=bool(data.get("passkey_verified", False)),
            passkey_id=data.get("passkey_id"),
            lease_duration=str(data.get("lease_duration", "single")),
            lease=ApprovalLease.from_dict(raw_lease) if isinstance(raw_lease, Mapping) else None,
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
    held_buttons: list[int] = field(default_factory=list)
    held_keys: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopInputResult:
        raw_buttons = data.get("held_buttons") or []
        raw_keys = data.get("held_keys") or []
        return cls(
            duration_ms=int(data.get("duration_ms", 0)),
            held_buttons=[int(b) for b in raw_buttons if isinstance(b, int)],
            held_keys=[str(k) for k in raw_keys if isinstance(k, str)],
        )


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
    labels: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxUsage:
        raw_labels = data.get("labels")
        labels = (
            {str(k): str(v) for k, v in raw_labels.items()}
            if isinstance(raw_labels, Mapping)
            else {}
        )
        return cls(
            sandbox_id=str(data["sandbox_id"]),
            name=data.get("name"),
            size=str(data["size"]),
            state=str(data["state"]),
            running_secs=int(data.get("running_secs", 0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            rate_usd_per_hr=float(data.get("rate_usd_per_hr", 0.0)),
            labels=labels,
        )


@dataclass(slots=True)
class SandboxUsageDetail:
    sandbox_id: str
    org_id: str
    size: str
    region: str
    state: str
    deleted: bool
    labels: dict[str, str]
    created_at: str
    updated_at: str
    running_secs: int
    compute_cost_nanodollars: int
    compute_cost_usd: float
    llm_spend_microdollars: int
    llm_cost_usd: float
    total_cost_usd: float
    sandbox_name: str | None = None
    destroyed_at: str | None = None
    llm_input_tokens: int = 0
    llm_output_tokens: int = 0
    llm_cache_read_tokens: int = 0
    llm_requests: int = 0
    llm_spend_by_model_usd: dict[str, float] = field(default_factory=dict)
    retention_days: int = 90

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxUsageDetail:
        raw_labels = data.get("labels")
        labels = (
            {str(k): str(v) for k, v in raw_labels.items()}
            if isinstance(raw_labels, Mapping)
            else {}
        )
        raw_models = data.get("llm_spend_by_model_usd")
        models = (
            {str(k): float(v) for k, v in raw_models.items()}
            if isinstance(raw_models, Mapping)
            else {}
        )
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            org_id=str(data.get("org_id", "")),
            sandbox_name=data.get("sandbox_name"),
            size=str(data.get("size", "default")),
            region=str(data.get("region", "")),
            state=str(data.get("state", "")),
            deleted=bool(data.get("deleted", False)),
            labels=labels,
            created_at=str(data.get("created_at", "")),
            destroyed_at=data.get("destroyed_at"),
            updated_at=str(data.get("updated_at", "")),
            running_secs=int(data.get("running_secs", 0)),
            compute_cost_nanodollars=int(data.get("compute_cost_nanodollars", 0)),
            compute_cost_usd=float(data.get("compute_cost_usd", 0.0)),
            llm_spend_microdollars=int(data.get("llm_spend_microdollars", 0)),
            llm_cost_usd=float(data.get("llm_cost_usd", 0.0)),
            total_cost_usd=float(data.get("total_cost_usd", 0.0)),
            llm_input_tokens=int(data.get("llm_input_tokens", 0)),
            llm_output_tokens=int(data.get("llm_output_tokens", 0)),
            llm_cache_read_tokens=int(data.get("llm_cache_read_tokens", 0)),
            llm_requests=int(data.get("llm_requests", 0)),
            llm_spend_by_model_usd=models,
            retention_days=int(data.get("retention_days", 90)),
        )


@dataclass(slots=True)
class BillingUsageGroupRow:
    key: str
    sandbox_count: int
    active_sandbox_count: int
    deleted_sandbox_count: int
    running_secs: int
    compute_cost_nanodollars: int
    compute_cost_usd: float
    llm_spend_microdollars: int
    llm_cost_usd: float
    total_cost_usd: float
    llm_input_tokens: int = 0
    llm_output_tokens: int = 0
    llm_cache_read_tokens: int = 0
    sandbox_id: str | None = None
    sandbox_name: str | None = None
    size: str | None = None
    state: str | None = None
    deleted: bool | None = None
    labels: dict[str, str] | None = None
    created_at: str | None = None
    destroyed_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BillingUsageGroupRow:
        raw_labels = data.get("labels")
        labels = (
            {str(k): str(v) for k, v in raw_labels.items()}
            if isinstance(raw_labels, Mapping)
            else None
        )
        raw_deleted = data.get("deleted")
        return cls(
            key=str(data.get("key", "")),
            sandbox_count=int(data.get("sandbox_count", 0)),
            active_sandbox_count=int(data.get("active_sandbox_count", 0)),
            deleted_sandbox_count=int(data.get("deleted_sandbox_count", 0)),
            running_secs=int(data.get("running_secs", 0)),
            compute_cost_nanodollars=int(data.get("compute_cost_nanodollars", 0)),
            compute_cost_usd=float(data.get("compute_cost_usd", 0.0)),
            llm_spend_microdollars=int(data.get("llm_spend_microdollars", 0)),
            llm_cost_usd=float(data.get("llm_cost_usd", 0.0)),
            total_cost_usd=float(data.get("total_cost_usd", 0.0)),
            llm_input_tokens=int(data.get("llm_input_tokens", 0)),
            llm_output_tokens=int(data.get("llm_output_tokens", 0)),
            llm_cache_read_tokens=int(data.get("llm_cache_read_tokens", 0)),
            sandbox_id=data.get("sandbox_id"),
            sandbox_name=data.get("sandbox_name"),
            size=data.get("size"),
            state=data.get("state"),
            deleted=bool(raw_deleted) if raw_deleted is not None else None,
            labels=labels,
            created_at=data.get("created_at"),
            destroyed_at=data.get("destroyed_at"),
        )


@dataclass(slots=True)
class BillingUsageReport:
    org_id: str
    from_at: str
    to_at: str
    from_unix: int
    to_unix: int
    group_by: str
    retention_days: int
    sandbox_count: int
    active_sandbox_count: int
    deleted_sandbox_count: int
    total_running_secs: int
    total_compute_cost_nanodollars: int
    total_compute_cost_usd: float
    total_llm_spend_microdollars: int
    total_llm_cost_usd: float
    total_cost_usd: float
    total_llm_input_tokens: int = 0
    total_llm_output_tokens: int = 0
    total_llm_cache_read_tokens: int = 0
    groups: list[BillingUsageGroupRow] = field(default_factory=list)
    top_spenders: list[SandboxUsageDetail] = field(default_factory=list)
    available_label_keys: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BillingUsageReport:
        return cls(
            org_id=str(data.get("org_id", "")),
            from_at=str(data.get("from", "")),
            to_at=str(data.get("to", "")),
            from_unix=int(data.get("from_unix", 0)),
            to_unix=int(data.get("to_unix", 0)),
            group_by=str(data.get("group_by", "sandbox")),
            retention_days=int(data.get("retention_days", 90)),
            sandbox_count=int(data.get("sandbox_count", 0)),
            active_sandbox_count=int(data.get("active_sandbox_count", 0)),
            deleted_sandbox_count=int(data.get("deleted_sandbox_count", 0)),
            total_running_secs=int(data.get("total_running_secs", 0)),
            total_compute_cost_nanodollars=int(data.get("total_compute_cost_nanodollars", 0)),
            total_compute_cost_usd=float(data.get("total_compute_cost_usd", 0.0)),
            total_llm_spend_microdollars=int(data.get("total_llm_spend_microdollars", 0)),
            total_llm_cost_usd=float(data.get("total_llm_cost_usd", 0.0)),
            total_cost_usd=float(data.get("total_cost_usd", 0.0)),
            total_llm_input_tokens=int(data.get("total_llm_input_tokens", 0)),
            total_llm_output_tokens=int(data.get("total_llm_output_tokens", 0)),
            total_llm_cache_read_tokens=int(data.get("total_llm_cache_read_tokens", 0)),
            groups=[
                BillingUsageGroupRow.from_dict(g)
                for g in (data.get("groups") or [])
                if isinstance(g, Mapping)
            ],
            top_spenders=[
                SandboxUsageDetail.from_dict(s)
                for s in (data.get("top_spenders") or [])
                if isinstance(s, Mapping)
            ],
            available_label_keys=[str(k) for k in (data.get("available_label_keys") or [])],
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
class PlanView:
    id: str
    name: str
    monthly_price_usd: float
    included_credits_usd: float
    credits_recurring: bool
    max_concurrent_sandboxes: int
    max_stored_sandboxes: int
    max_size: str
    allow_xlarge: bool
    allowed_sizes: list[str] = field(default_factory=list)
    max_active_vcpus: int | None = None
    max_active_ram_mib: int | None = None
    max_manual_snapshots: int = 0
    max_snapshot_storage_mib: int = 0
    max_volumes: int = 0
    max_volume_size_gib: int = 0
    max_volume_total_gib: int = 0
    max_rewind_checkpoints: int = 0
    max_forensic_storage_mib: int = 0
    max_debug_artifacts: int = 0
    max_debug_artifact_ttl_hours: int = 0
    max_vcr_cassettes: int = 0
    max_vcr_storage_mib: int = 0
    max_custom_templates: int = 0
    max_custom_warm_pool_vms: int = 0
    max_sleeping_storage_mib: int = 0
    audit_retention_days: int = 0
    idle_cleanup_days: int | None = None
    shared_slack_support: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PlanView:
        raw_vcpus = data.get("max_active_vcpus")
        raw_ram = data.get("max_active_ram_mib")
        raw_cleanup = data.get("idle_cleanup_days")
        return cls(
            id=str(data.get("id", "")),
            name=str(data.get("name", "")),
            monthly_price_usd=float(data.get("monthly_price_usd", 0.0)),
            included_credits_usd=float(data.get("included_credits_usd", 0.0)),
            credits_recurring=bool(data.get("credits_recurring", False)),
            max_concurrent_sandboxes=int(data.get("max_concurrent_sandboxes", 0)),
            max_stored_sandboxes=int(data.get("max_stored_sandboxes", 0)),
            max_size=str(data.get("max_size", "")),
            allow_xlarge=bool(data.get("allow_xlarge", False)),
            allowed_sizes=[str(s) for s in (data.get("allowed_sizes") or [])],
            max_active_vcpus=int(raw_vcpus) if raw_vcpus is not None else None,
            max_active_ram_mib=int(raw_ram) if raw_ram is not None else None,
            max_manual_snapshots=int(data.get("max_manual_snapshots", 0)),
            max_snapshot_storage_mib=int(data.get("max_snapshot_storage_mib", 0)),
            max_volumes=int(data.get("max_volumes", 0)),
            max_volume_size_gib=int(data.get("max_volume_size_gib", 0)),
            max_volume_total_gib=int(data.get("max_volume_total_gib", 0)),
            max_rewind_checkpoints=int(data.get("max_rewind_checkpoints", 0)),
            max_forensic_storage_mib=int(data.get("max_forensic_storage_mib", 0)),
            max_debug_artifacts=int(data.get("max_debug_artifacts", 0)),
            max_debug_artifact_ttl_hours=int(data.get("max_debug_artifact_ttl_hours", 0)),
            max_vcr_cassettes=int(data.get("max_vcr_cassettes", 0)),
            max_vcr_storage_mib=int(data.get("max_vcr_storage_mib", 0)),
            max_custom_templates=int(data.get("max_custom_templates", 0)),
            max_custom_warm_pool_vms=int(data.get("max_custom_warm_pool_vms", 0)),
            max_sleeping_storage_mib=int(data.get("max_sleeping_storage_mib", 0)),
            audit_retention_days=int(data.get("audit_retention_days", 0)),
            idle_cleanup_days=int(raw_cleanup) if raw_cleanup is not None else None,
            shared_slack_support=bool(data.get("shared_slack_support", False)),
        )


@dataclass(slots=True)
class BillingPlansResult:
    current_plan: str
    plans: list[PlanView] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BillingPlansResult:
        return cls(
            current_plan=str(data.get("current_plan", "")),
            plans=[PlanView.from_dict(p) for p in (data.get("plans") or [])],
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
    org_id: str | None = None
    billing_org_id: str | None = None
    billing_org_name: str | None = None
    plan_tier: str | None = None
    max_concurrent_sandboxes: int | None = None
    max_stored_sandboxes: int | None = None
    max_active_vcpus: int | None = None
    max_active_ram_mib: int | None = None
    active_vcpus: int = 0
    active_ram_mib: int = 0
    stored_sandboxes: int = 0
    forensic_storage_mib: int = 0
    vcr_storage_mib: int = 0
    sleeping_storage_mib: int = 0
    active_debug_artifacts: int = 0
    vcr_cassettes_count: int = 0
    allow_xlarge: bool | None = None
    granted_credits_usd: float = 0.0
    total_credits_usd: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BalanceSummary:
        raw_max_conc = data.get("max_concurrent_sandboxes")
        raw_max_stored = data.get("max_stored_sandboxes")
        raw_max_vcpus = data.get("max_active_vcpus")
        raw_max_ram = data.get("max_active_ram_mib")
        raw_allow_xl = data.get("allow_xlarge")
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
            org_id=str(data["org_id"]) if data.get("org_id") is not None else None,
            billing_org_id=str(data["billing_org_id"]) if data.get("billing_org_id") is not None else None,
            billing_org_name=str(data["billing_org_name"]) if data.get("billing_org_name") is not None else None,
            plan_tier=str(data["plan_tier"]) if data.get("plan_tier") is not None else None,
            max_concurrent_sandboxes=int(raw_max_conc) if raw_max_conc is not None else None,
            max_stored_sandboxes=int(raw_max_stored) if raw_max_stored is not None else None,
            max_active_vcpus=int(raw_max_vcpus) if raw_max_vcpus is not None else None,
            max_active_ram_mib=int(raw_max_ram) if raw_max_ram is not None else None,
            active_vcpus=int(data.get("active_vcpus") or 0),
            active_ram_mib=int(data.get("active_ram_mib") or 0),
            stored_sandboxes=int(data.get("stored_sandboxes") or 0),
            forensic_storage_mib=int(data.get("forensic_storage_mib") or 0),
            vcr_storage_mib=int(data.get("vcr_storage_mib") or 0),
            sleeping_storage_mib=int(data.get("sleeping_storage_mib") or 0),
            active_debug_artifacts=int(data.get("active_debug_artifacts") or 0),
            vcr_cassettes_count=int(data.get("vcr_cassettes_count") or 0),
            allow_xlarge=bool(raw_allow_xl) if raw_allow_xl is not None else None,
            granted_credits_usd=float(data.get("granted_credits_usd", 0.0)),
            total_credits_usd=float(data.get("total_credits_usd", 0.0)),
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
    demo_running_sandboxes: int = 0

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
            demo_running_sandboxes=int(data.get("demo_running_sandboxes", 0)),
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
    secret_kind: str = "static"
    engine_metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecretView:
        raw_meta = data.get("engine_metadata")
        meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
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
            secret_kind=str(data.get("secret_kind") or "static"),
            engine_metadata=meta,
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
    active_vcpus: int = 0
    active_ram_mib: int = 0
    max_active_vcpus: int | None = None
    max_active_ram_mib: int | None = None
    stored_sandboxes: int = 0
    max_stored_sandboxes: int | None = None
    billing_org_id: str | None = None
    billing_org_name: str | None = None
    free_tier_weekly_used_secs: int = 0
    free_tier_weekly_limit_secs: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConsoleBillingSummary:
        rem = data.get("credits_remaining_usd", data.get("remaining_credits_usd", 0.0))
        raw_limit = data.get("free_tier_weekly_limit_secs")
        raw_max_vcpus = data.get("max_active_vcpus")
        raw_max_ram = data.get("max_active_ram_mib")
        raw_max_stored = data.get("max_stored_sandboxes")
        return cls(
            credits_remaining_usd=float(rem),
            current_burn_rate_usd_per_hr=float(data.get("current_burn_rate_usd_per_hr", 0.0)),
            active_vcpus=int(data.get("active_vcpus") or 0),
            active_ram_mib=int(data.get("active_ram_mib") or 0),
            max_active_vcpus=int(raw_max_vcpus) if raw_max_vcpus is not None else None,
            max_active_ram_mib=int(raw_max_ram) if raw_max_ram is not None else None,
            stored_sandboxes=int(data.get("stored_sandboxes") or 0),
            max_stored_sandboxes=int(raw_max_stored) if raw_max_stored is not None else None,
            billing_org_id=str(data["billing_org_id"]) if data.get("billing_org_id") is not None else None,
            billing_org_name=str(data["billing_org_name"]) if data.get("billing_org_name") is not None else None,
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


@dataclass(slots=True)
class ObservedDomainEntry:
    domain: str
    hits: int
    first_seen_unix: int
    last_seen_unix: int
    via_dns: bool
    via_tls: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ObservedDomainEntry:
        return cls(
            domain=str(data.get("domain", "")),
            hits=int(data.get("hits", 0)),
            first_seen_unix=int(data.get("first_seen_unix", 0)),
            last_seen_unix=int(data.get("last_seen_unix", 0)),
            via_dns=bool(data.get("via_dns", False)),
            via_tls=bool(data.get("via_tls", False)),
        )


@dataclass(slots=True)
class BlockedDomainEntry:
    domain: str
    hits: int
    last_blocked_unix: int
    reason: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BlockedDomainEntry:
        return cls(
            domain=str(data.get("domain", "")),
            hits=int(data.get("hits", 0)),
            last_blocked_unix=int(data.get("last_blocked_unix", 0)),
            reason=str(data.get("reason", "")),
        )


@dataclass(slots=True)
class NetworkPolicyObservationResult:
    sandbox_id: str
    outbound: str
    auto_locked: bool
    allow_domains: list[str] = field(default_factory=list)
    observed_domains: list[ObservedDomainEntry] = field(default_factory=list)
    blocked_domains: list[BlockedDomainEntry] = field(default_factory=list)
    suggested_wildcards: list[str] = field(default_factory=list)
    learn_window_secs: int | None = None
    learn_started_unix: int | None = None
    learn_until_unix: int | None = None
    auto_locked_unix: int | None = None
    recent_egress_trace: list[ReceiptEgressTraceEntry] = field(default_factory=list)
    doom_loop_status: DoomLoopStatus | None = None
    vcr_status: VcrStatus | None = None
    dlp_status: DlpStatus | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NetworkPolicyObservationResult:
        raw_dl = data.get("doom_loop_status")
        raw_vcr = data.get("vcr_status")
        raw_dlp = data.get("dlp_status")
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            outbound=str(data.get("outbound", "")),
            auto_locked=bool(data.get("auto_locked", False)),
            allow_domains=list(data.get("allow_domains") or []),
            observed_domains=[
                ObservedDomainEntry.from_dict(x) for x in (data.get("observed_domains") or [])
            ],
            blocked_domains=[
                BlockedDomainEntry.from_dict(x) for x in (data.get("blocked_domains") or [])
            ],
            suggested_wildcards=list(data.get("suggested_wildcards") or []),
            learn_window_secs=(
                int(data["learn_window_secs"]) if data.get("learn_window_secs") is not None else None
            ),
            learn_started_unix=(
                int(data["learn_started_unix"])
                if data.get("learn_started_unix") is not None
                else None
            ),
            learn_until_unix=(
                int(data["learn_until_unix"]) if data.get("learn_until_unix") is not None else None
            ),
            auto_locked_unix=(
                int(data["auto_locked_unix"]) if data.get("auto_locked_unix") is not None else None
            ),
            recent_egress_trace=[
                ReceiptEgressTraceEntry.from_dict(t)
                for t in (data.get("recent_egress_trace") or [])
                if isinstance(t, Mapping)
            ],
            doom_loop_status=DoomLoopStatus.from_dict(raw_dl) if isinstance(raw_dl, Mapping) else None,
            vcr_status=VcrStatus.from_dict(raw_vcr) if isinstance(raw_vcr, Mapping) else None,
            dlp_status=DlpStatus.from_dict(raw_dlp) if isinstance(raw_dlp, Mapping) else None,
        )


@dataclass(slots=True)
class BrowserStartResult:
    sandbox_id: str
    websocket_port: int
    cdp_port: int
    display: str
    profile_dir: str | None = None
    browser_url: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BrowserStartResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            websocket_port=int(data.get("websocket_port", 0)),
            cdp_port=int(data.get("cdp_port", 0)),
            display=str(data.get("display", "")),
            profile_dir=data.get("profile_dir"),
            browser_url=data.get("browser_url"),
        )


@dataclass(slots=True)
class DesktopRecordResult:
    sandbox_id: str
    target: str
    output_path: str
    recording: bool = False
    stopped: bool = False
    display: str = ""
    fps: int = 30
    width: int = 0
    height: int = 0
    started_unix: int = 0
    duration_ms: int = 0
    size_bytes: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopRecordResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            target=str(data.get("target", "desktop")),
            output_path=str(data.get("output_path", "")),
            recording=bool(data.get("recording", False)),
            stopped=bool(data.get("stopped", False)),
            display=str(data.get("display", "")),
            fps=int(data.get("fps", 30)),
            width=int(data.get("width", 0)),
            height=int(data.get("height", 0)),
            started_unix=int(data.get("started_unix", 0)),
            duration_ms=int(data.get("duration_ms", 0)),
            size_bytes=int(data.get("size_bytes", 0)),
        )


@dataclass(slots=True)
class WebhookView:
    id: str
    url: str
    events: list[str]
    enabled: bool
    secret: str | None = None
    secret_prefix: str | None = None
    created_at: str = ""
    last_delivery_at: str | None = None
    last_status_code: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebhookView:
        raw_status = data.get("last_status_code")
        return cls(
            id=str(data.get("id", "")),
            url=str(data.get("url", "")),
            events=list(data.get("events") or []),
            enabled=bool(data.get("enabled", True)),
            secret=data.get("secret"),
            secret_prefix=data.get("secret_prefix"),
            created_at=str(data.get("created_at") or ""),
            last_delivery_at=data.get("last_delivery_at"),
            last_status_code=int(raw_status) if raw_status is not None else None,
        )


@dataclass(slots=True)
class ApiKeyView:
    id: str
    name: str
    key_prefix: str
    org_id: str | None = None
    key: str | None = None
    plan: str | None = None
    scopes: list[str] = field(default_factory=list)
    sandbox_ids: list[str] | None = None
    parent_key_id: str | None = None
    attenuation_depth: int = 0
    active: bool = True
    created_at: str = ""
    expires_at: str | None = None
    expires_at_unix: int | None = None
    revoked_at: str | None = None
    disabled_at: str | None = None
    rotated_at: str | None = None
    previous_key_prefix: str | None = None
    previous_key_expires_at: str | None = None
    request_count: int = 0
    previous_key_request_count: int = 0
    previous_key_last_used_at: str | None = None
    last_used_at: str | None = None
    auto_scope_mode: str | None = None
    auto_scope_window_days: int | None = None
    auto_scope_started_at: str | None = None
    auto_scope_lock_at: str | None = None
    auto_scope_locked_at: str | None = None
    observed_scopes: list[str] = field(default_factory=list)
    auto_scope_initial_scopes: list[str] = field(default_factory=list)
    last_denied_scope: str | None = None
    last_denied_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApiKeyView:
        raw_days = data.get("auto_scope_window_days")
        raw_sandbox_ids = data.get("sandbox_ids")
        raw_exp_unix = data.get("expires_at_unix")
        raw_depth = data.get("attenuation_depth")
        return cls(
            id=str(data.get("id", "")),
            org_id=data.get("org_id"),
            name=str(data.get("name", "")),
            key_prefix=str(data.get("key_prefix", "")),
            key=data.get("key"),
            plan=data.get("plan"),
            scopes=list(data.get("scopes") or []),
            sandbox_ids=list(raw_sandbox_ids) if raw_sandbox_ids is not None else None,
            parent_key_id=data.get("parent_key_id"),
            attenuation_depth=int(raw_depth) if raw_depth is not None else 0,
            active=bool(data.get("active", True)),
            created_at=str(data.get("created_at") or ""),
            expires_at=data.get("expires_at"),
            expires_at_unix=int(raw_exp_unix) if raw_exp_unix is not None else None,
            revoked_at=data.get("revoked_at"),
            disabled_at=data.get("disabled_at"),
            rotated_at=data.get("rotated_at"),
            previous_key_prefix=data.get("previous_key_prefix"),
            previous_key_expires_at=data.get("previous_key_expires_at"),
            request_count=int(data.get("request_count") or 0),
            previous_key_request_count=int(data.get("previous_key_request_count") or 0),
            previous_key_last_used_at=data.get("previous_key_last_used_at"),
            last_used_at=data.get("last_used_at"),
            auto_scope_mode=data.get("auto_scope_mode"),
            auto_scope_window_days=int(raw_days) if raw_days is not None else None,
            auto_scope_started_at=data.get("auto_scope_started_at"),
            auto_scope_lock_at=data.get("auto_scope_lock_at"),
            auto_scope_locked_at=data.get("auto_scope_locked_at"),
            observed_scopes=list(data.get("observed_scopes") or []),
            auto_scope_initial_scopes=list(data.get("auto_scope_initial_scopes") or []),
            last_denied_scope=data.get("last_denied_scope"),
            last_denied_at=data.get("last_denied_at"),
        )


@dataclass(slots=True)
class ApiKeyRotatedView:
    id: str
    org_id: str
    name: str
    key: str
    key_prefix: str
    grace_period_secs: int = 0
    rotated_at: str = ""
    previous_key_prefix: str | None = None
    previous_key_expires_at: str | None = None
    scopes: list[str] = field(default_factory=list)
    sandbox_ids: list[str] | None = None
    active: bool = True
    expires_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApiKeyRotatedView:
        raw_sandbox_ids = data.get("sandbox_ids")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            key=str(data.get("key", "")),
            key_prefix=str(data.get("key_prefix", "")),
            grace_period_secs=int(data.get("grace_period_secs") or 0),
            rotated_at=str(data.get("rotated_at") or ""),
            previous_key_prefix=data.get("previous_key_prefix"),
            previous_key_expires_at=data.get("previous_key_expires_at"),
            scopes=list(data.get("scopes") or []),
            sandbox_ids=list(raw_sandbox_ids) if raw_sandbox_ids is not None else None,
            active=bool(data.get("active", True)),
            expires_at=data.get("expires_at"),
        )


@dataclass(slots=True)
class ApiKeyUsageView:
    id: str
    org_id: str
    name: str
    key_prefix: str
    active: bool = True
    created_at: str = ""
    expires_at: str | None = None
    revoked_at: str | None = None
    disabled_at: str | None = None
    rotated_at: str | None = None
    previous_key_prefix: str | None = None
    previous_key_expires_at: str | None = None
    request_count: int = 0
    previous_key_request_count: int = 0
    last_used_at: str | None = None
    previous_key_last_used_at: str | None = None
    observed_scopes: list[str] = field(default_factory=list)
    last_denied_scope: str | None = None
    last_denied_at: str | None = None
    recent_audit_events_count: int = 0
    recent_actions: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApiKeyUsageView:
        raw_actions = data.get("recent_actions")
        actions = (
            {str(k): int(v) for k, v in raw_actions.items()}
            if isinstance(raw_actions, Mapping)
            else {}
        )
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            key_prefix=str(data.get("key_prefix", "")),
            active=bool(data.get("active", True)),
            created_at=str(data.get("created_at") or ""),
            expires_at=data.get("expires_at"),
            revoked_at=data.get("revoked_at"),
            disabled_at=data.get("disabled_at"),
            rotated_at=data.get("rotated_at"),
            previous_key_prefix=data.get("previous_key_prefix"),
            previous_key_expires_at=data.get("previous_key_expires_at"),
            request_count=int(data.get("request_count") or 0),
            previous_key_request_count=int(data.get("previous_key_request_count") or 0),
            last_used_at=data.get("last_used_at"),
            previous_key_last_used_at=data.get("previous_key_last_used_at"),
            observed_scopes=list(data.get("observed_scopes") or []),
            last_denied_scope=data.get("last_denied_scope"),
            last_denied_at=data.get("last_denied_at"),
            recent_audit_events_count=int(data.get("recent_audit_events_count") or 0),
            recent_actions=actions,
        )


@dataclass(slots=True)
class ApiKeySelfView:
    id: str
    org_id: str
    name: str
    key_prefix: str
    scopes: list[str] = field(default_factory=list)
    sandbox_ids: list[str] | None = None
    active: bool = True
    created_at: str = ""
    expires_at: str | None = None
    expires_at_unix: int | None = None
    parent_key_id: str | None = None
    attenuation_depth: int = 0
    auto_scope_status: str = "static"
    auto_scope_mode: str = "static"
    auto_scope_window_days: int | None = None
    auto_scope_started_at: str | None = None
    auto_scope_lock_at: str | None = None
    auto_scope_locked_at: str | None = None
    observed_scopes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApiKeySelfView:
        raw_days = data.get("auto_scope_window_days")
        raw_sandbox_ids = data.get("sandbox_ids")
        raw_exp_unix = data.get("expires_at_unix")
        raw_depth = data.get("attenuation_depth")
        status = str(data.get("auto_scope_status") or data.get("auto_scope_mode") or "static")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            key_prefix=str(data.get("key_prefix", "")),
            scopes=list(data.get("scopes") or []),
            sandbox_ids=list(raw_sandbox_ids) if raw_sandbox_ids is not None else None,
            active=bool(data.get("active", True)),
            created_at=str(data.get("created_at") or ""),
            expires_at=data.get("expires_at"),
            expires_at_unix=int(raw_exp_unix) if raw_exp_unix is not None else None,
            parent_key_id=data.get("parent_key_id"),
            attenuation_depth=int(raw_depth) if raw_depth is not None else 0,
            auto_scope_status=status,
            auto_scope_mode=str(data.get("auto_scope_mode") or status),
            auto_scope_window_days=int(raw_days) if raw_days is not None else None,
            auto_scope_started_at=data.get("auto_scope_started_at"),
            auto_scope_lock_at=data.get("auto_scope_lock_at"),
            auto_scope_locked_at=data.get("auto_scope_locked_at"),
            observed_scopes=list(data.get("observed_scopes") or []),
        )


@dataclass(slots=True)
class OrgSummaryView:
    id: str
    slug: str
    name: str
    role: str
    is_primary: bool
    is_active: bool
    plan_tier: str
    auto_attach_default_vlan: bool = True
    running_sandboxes: int = 0
    total_sandboxes: int = 0
    current_burn_rate_usd_per_hr: float = 0.0
    billing_org_id: str | None = None
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OrgSummaryView:
        return cls(
            id=str(data.get("id", "")),
            slug=str(data.get("slug", "")),
            name=str(data.get("name", "")),
            role=str(data.get("role", "")),
            is_primary=bool(data.get("is_primary", False)),
            is_active=bool(data.get("is_active", False)),
            plan_tier=str(data.get("plan_tier", "")),
            billing_org_id=data.get("billing_org_id"),
            auto_attach_default_vlan=bool(data.get("auto_attach_default_vlan", True)),
            running_sandboxes=int(data.get("running_sandboxes", 0)),
            total_sandboxes=int(data.get("total_sandboxes", 0)),
            current_burn_rate_usd_per_hr=float(data.get("current_burn_rate_usd_per_hr", 0.0)),
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(slots=True)
class VlanMemberView:
    sandbox_id: str
    state: str
    vlan_ip: str
    internal_dns: str
    name: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanMemberView:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            name=data.get("name"),
            state=str(data.get("state", "")),
            vlan_ip=str(data.get("vlan_ip", "")),
            internal_dns=str(data.get("internal_dns", "")),
        )


@dataclass(slots=True)
class VlanTailscaleConfigView:
    enabled: bool
    hostname: str
    auth_key_preview: str = ""
    advertise_vlan_routes: bool = False
    accept_tailnet_routes: bool = False
    allowed_tailnet_cidrs: list[str] = field(default_factory=list)
    node_id: str | None = None
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanTailscaleConfigView:
        return cls(
            enabled=bool(data.get("enabled", False)),
            hostname=str(data.get("hostname") or ""),
            auth_key_preview=str(data.get("auth_key_preview") or ""),
            advertise_vlan_routes=bool(data.get("advertise_vlan_routes", False)),
            accept_tailnet_routes=bool(data.get("accept_tailnet_routes", False)),
            allowed_tailnet_cidrs=list(data.get("allowed_tailnet_cidrs") or []),
            node_id=data.get("node_id"),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class VlanTailscaleStatus:
    vlan_id: str
    state: str
    tailscale_ip: str | None = None
    hostname: str | None = None
    advertise_vlan_routes: bool = False
    accept_tailnet_routes: bool = False
    allowed_tailnet_cidrs: list[str] = field(default_factory=list)
    advertised_routes: list[str] = field(default_factory=list)
    peer_count: int = 0
    last_error: str | None = None
    tailscaled_available: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanTailscaleStatus:
        return cls(
            vlan_id=str(data.get("vlan_id") or ""),
            state=str(data.get("state") or ""),
            tailscale_ip=data.get("tailscale_ip"),
            hostname=data.get("hostname"),
            advertise_vlan_routes=bool(data.get("advertise_vlan_routes", False)),
            accept_tailnet_routes=bool(data.get("accept_tailnet_routes", False)),
            allowed_tailnet_cidrs=list(data.get("allowed_tailnet_cidrs") or []),
            advertised_routes=list(data.get("advertised_routes") or []),
            peer_count=int(data.get("peer_count", 0) or 0),
            last_error=data.get("last_error"),
            tailscaled_available=bool(data.get("tailscaled_available", False)),
        )


@dataclass(slots=True)
class VlanTailscaleResult:
    vlan_id: str
    vlan_slug: str
    vlan_cidr: str
    vni: int = 0
    configured: bool = False
    config: VlanTailscaleConfigView | None = None
    status: VlanTailscaleStatus | None = None
    failed_sync_sandbox_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanTailscaleResult:
        raw_cfg = data.get("config")
        raw_st = data.get("status")
        return cls(
            vlan_id=str(data.get("vlan_id") or ""),
            vlan_slug=str(data.get("vlan_slug") or ""),
            vlan_cidr=str(data.get("vlan_cidr") or ""),
            vni=int(data.get("vni", 0) or 0),
            configured=bool(data.get("configured", False)),
            config=VlanTailscaleConfigView.from_dict(raw_cfg) if isinstance(raw_cfg, Mapping) else None,
            status=VlanTailscaleStatus.from_dict(raw_st) if isinstance(raw_st, Mapping) else None,
            failed_sync_sandbox_ids=list(data.get("failed_sync_sandbox_ids") or []),
        )


@dataclass(slots=True)
class DisconnectVlanTailscaleResult:
    disconnected: bool
    vlan_id: str
    vlan_slug: str = ""
    status: VlanTailscaleStatus | None = None
    failed_sync_sandbox_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DisconnectVlanTailscaleResult:
        raw_st = data.get("status")
        return cls(
            disconnected=bool(data.get("disconnected", True)),
            vlan_id=str(data.get("vlan_id") or ""),
            vlan_slug=str(data.get("vlan_slug") or ""),
            status=VlanTailscaleStatus.from_dict(raw_st) if isinstance(raw_st, Mapping) else None,
            failed_sync_sandbox_ids=list(data.get("failed_sync_sandbox_ids") or []),
        )


@dataclass(slots=True)
class VlanServiceGrant:
    id: str
    org_id: str
    vlan_id: str
    target_sandbox_id: str
    target_port: int
    protocol: str = "tcp"
    wake_on_connect: bool = True
    source_sandbox_id: str | None = None
    target_vlan_ip: str | None = None
    label: str | None = None
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanServiceGrant:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            vlan_id=str(data.get("vlan_id") or ""),
            source_sandbox_id=(
                str(data["source_sandbox_id"])
                if data.get("source_sandbox_id") is not None
                else None
            ),
            target_sandbox_id=str(data.get("target_sandbox_id") or ""),
            target_vlan_ip=(
                str(data["target_vlan_ip"])
                if data.get("target_vlan_ip") is not None
                else None
            ),
            target_port=int(data.get("target_port", 0) or 0),
            protocol=str(data.get("protocol") or "tcp"),
            wake_on_connect=bool(data.get("wake_on_connect", True)),
            label=str(data["label"]) if data.get("label") is not None else None,
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(slots=True)
class VlanView:
    id: str
    org_id: str
    slug: str
    name: str
    cidr: str
    is_default: bool
    vni: int = 0
    tailscale: VlanTailscaleConfigView | None = None
    member_count: int = 0
    running_count: int = 0
    members: list[VlanMemberView] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VlanView:
        raw_ts = data.get("tailscale")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            slug=str(data.get("slug", "")),
            name=str(data.get("name", "")),
            cidr=str(data.get("cidr", "")),
            vni=int(data.get("vni", 0) or 0),
            is_default=bool(data.get("is_default", False)),
            tailscale=(
                VlanTailscaleConfigView.from_dict(raw_ts) if isinstance(raw_ts, Mapping) else None
            ),
            member_count=int(data.get("member_count", 0)),
            running_count=int(data.get("running_count", 0)),
            members=[VlanMemberView.from_dict(m) for m in (data.get("members") or [])],
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class DsseSignature:
    keyid: str
    sig: str

    def to_dict(self) -> dict[str, Any]:
        return {"keyid": self.keyid, "sig": self.sig}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DsseSignature:
        return cls(keyid=str(data.get("keyid", "")), sig=str(data.get("sig", "")))


@dataclass(slots=True)
class DsseEnvelope:
    payloadType: str
    payload: str
    signatures: list[DsseSignature] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "payloadType": self.payloadType,
            "payload": self.payload,
            "signatures": [
                s.to_dict() if isinstance(s, DsseSignature) else dict(s) for s in self.signatures
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DsseEnvelope:
        return cls(
            payloadType=str(data.get("payloadType", "")),
            payload=str(data.get("payload", "")),
            signatures=[DsseSignature.from_dict(s) for s in (data.get("signatures") or [])],
        )


@dataclass(slots=True)
class ReceiptJwk:
    kty: str
    crv: str
    kid: str
    x: str
    use: str | None = None
    alg: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptJwk:
        return cls(
            kty=str(data.get("kty", "")),
            crv=str(data.get("crv", "")),
            kid=str(data.get("kid", "")),
            x=str(data.get("x", "")),
            use=data.get("use"),
            alg=data.get("alg"),
        )


@dataclass(slots=True)
class ReceiptJwks:
    keys: list[ReceiptJwk] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptJwks:
        return cls(keys=[ReceiptJwk.from_dict(k) for k in (data.get("keys") or [])])


@dataclass(slots=True)
class ReceiptProcedureMetadata:
    procedure_id: str
    procedure_slug: str
    revision: int
    invocation_id: str
    phase: str
    manifest_sha256: str = ""
    artifact_sha256: str | None = None
    input_sha256: str | None = None
    plan_hash: str | None = None
    idempotency_key: str | None = None
    authority_grant_id: str | None = None
    authority_source_id: str | None = None
    authority_source_version: int | None = None
    authority_facts_commitment: str | None = None
    authority_operation_sha256: str | None = None
    authority_attempt_epoch: int | None = None
    authority_dispatch_status: str | None = None
    authority_upstream_status: int | None = None
    authority_request_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "procedure_id": self.procedure_id,
            "procedure_slug": self.procedure_slug,
            "revision": int(self.revision),
            "invocation_id": self.invocation_id,
            "phase": self.phase,
        }
        if self.manifest_sha256:
            out["manifest_sha256"] = self.manifest_sha256
        if self.artifact_sha256 is not None:
            out["artifact_sha256"] = self.artifact_sha256
        if self.input_sha256 is not None:
            out["input_sha256"] = self.input_sha256
        if self.plan_hash is not None:
            out["plan_hash"] = self.plan_hash
        if self.idempotency_key is not None:
            out["idempotency_key"] = self.idempotency_key
        if self.authority_grant_id is not None:
            out["authority_grant_id"] = self.authority_grant_id
        if self.authority_source_id is not None:
            out["authority_source_id"] = self.authority_source_id
        if self.authority_source_version is not None:
            out["authority_source_version"] = int(self.authority_source_version)
        if self.authority_facts_commitment is not None:
            out["authority_facts_commitment"] = self.authority_facts_commitment
        if self.authority_operation_sha256 is not None:
            out["authority_operation_sha256"] = self.authority_operation_sha256
        if self.authority_attempt_epoch is not None:
            out["authority_attempt_epoch"] = int(self.authority_attempt_epoch)
        if self.authority_dispatch_status is not None:
            out["authority_dispatch_status"] = self.authority_dispatch_status
        if self.authority_upstream_status is not None:
            out["authority_upstream_status"] = int(self.authority_upstream_status)
        if self.authority_request_sha256 is not None:
            out["authority_request_sha256"] = self.authority_request_sha256
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptProcedureMetadata:
        return cls(
            procedure_id=str(data.get("procedure_id") or ""),
            procedure_slug=str(data.get("procedure_slug") or ""),
            revision=_as_int(data.get("revision"), 0),
            invocation_id=str(data.get("invocation_id") or ""),
            phase=str(data.get("phase") or ""),
            manifest_sha256=str(data.get("manifest_sha256") or ""),
            artifact_sha256=data.get("artifact_sha256"),
            input_sha256=data.get("input_sha256"),
            plan_hash=data.get("plan_hash"),
            idempotency_key=data.get("idempotency_key"),
            authority_grant_id=data.get("authority_grant_id"),
            authority_source_id=data.get("authority_source_id"),
            authority_source_version=_opt_int(data.get("authority_source_version")),
            authority_facts_commitment=data.get("authority_facts_commitment"),
            authority_operation_sha256=data.get("authority_operation_sha256"),
            authority_attempt_epoch=_opt_int(data.get("authority_attempt_epoch")),
            authority_dispatch_status=data.get("authority_dispatch_status"),
            authority_upstream_status=_opt_int(data.get("authority_upstream_status")),
            authority_request_sha256=data.get("authority_request_sha256"),
        )


@dataclass(slots=True)
class SignedExecutionReceipt:
    id: str
    org_id: str
    sandbox_id: str
    trigger: str
    key_id: str
    payload_sha256: str
    issued_at: str
    envelope: DsseEnvelope
    receipt: dict[str, Any] = field(default_factory=dict)

    @property
    def debug_artifact(self) -> ReceiptDebugArtifact | None:
        raw = self.receipt.get("debug_artifact")
        if isinstance(raw, Mapping):
            return ReceiptDebugArtifact.from_dict(raw)
        return None

    @property
    def debug_artifact_refused_reason(self) -> str | None:
        raw = self.receipt.get("debug_artifact_refused_reason")
        if isinstance(raw, str) and raw.strip():
            return raw
        return None

    @property
    def llm_spend_usd(self) -> float | None:
        raw = self.receipt.get("llm_spend_usd")
        return float(raw) if raw is not None else None

    @property
    def llm_input_tokens(self) -> int | None:
        raw = self.receipt.get("llm_input_tokens")
        return int(raw) if raw is not None else None

    @property
    def llm_output_tokens(self) -> int | None:
        raw = self.receipt.get("llm_output_tokens")
        return int(raw) if raw is not None else None

    @property
    def llm_cache_read_tokens(self) -> int | None:
        raw = self.receipt.get("llm_cache_read_tokens")
        return int(raw) if raw is not None else None

    @property
    def procedure(self) -> ReceiptProcedureMetadata | None:
        raw = self.receipt.get("procedure")
        if isinstance(raw, Mapping):
            return ReceiptProcedureMetadata.from_dict(raw)
        return None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignedExecutionReceipt:
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            sandbox_id=str(data.get("sandbox_id", "")),
            trigger=str(data.get("trigger", "")),
            key_id=str(data.get("key_id", "")),
            payload_sha256=str(data.get("payload_sha256", "")),
            issued_at=str(data.get("issued_at", "")),
            envelope=DsseEnvelope.from_dict(data.get("envelope") or {}),
            receipt=dict(data.get("receipt") or {}),
        )


@dataclass(slots=True)
class VerifyReceiptResult:
    valid: bool
    key_id: str
    payload_sha256: str
    receipt: dict[str, Any] = field(default_factory=dict)

    @property
    def llm_spend_usd(self) -> float | None:
        raw = self.receipt.get("llm_spend_usd")
        return float(raw) if raw is not None else None

    @property
    def llm_input_tokens(self) -> int | None:
        raw = self.receipt.get("llm_input_tokens")
        return int(raw) if raw is not None else None

    @property
    def llm_output_tokens(self) -> int | None:
        raw = self.receipt.get("llm_output_tokens")
        return int(raw) if raw is not None else None

    @property
    def llm_cache_read_tokens(self) -> int | None:
        raw = self.receipt.get("llm_cache_read_tokens")
        return int(raw) if raw is not None else None

    @property
    def procedure(self) -> ReceiptProcedureMetadata | None:
        raw = self.receipt.get("procedure")
        if isinstance(raw, Mapping):
            return ReceiptProcedureMetadata.from_dict(raw)
        return None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerifyReceiptResult:
        return cls(
            valid=bool(data.get("valid", False)),
            key_id=str(data.get("key_id", "")),
            payload_sha256=str(data.get("payload_sha256", "")),
            receipt=dict(data.get("receipt") or {}),
        )


@dataclass(slots=True)
class RaceRecord:
    id: str
    org_id: str
    source_sandbox_id: str
    status: str
    budget_group_id: str
    branch_ids: list[str] = field(default_factory=list)
    name: str | None = None
    max_compute_cost_usd: float | None = None
    max_llm_spend_usd: float | None = None
    winner_sandbox_id: str | None = None
    winner_receipt_id: str | None = None
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RaceRecord:
        raw_cap = data.get("max_compute_cost_usd")
        raw_llm_cap = data.get("max_llm_spend_usd")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            source_sandbox_id=str(data.get("source_sandbox_id", "")),
            name=data.get("name"),
            status=str(data.get("status", "")),
            budget_group_id=str(data.get("budget_group_id", "")),
            max_compute_cost_usd=float(raw_cap) if raw_cap is not None else None,
            max_llm_spend_usd=float(raw_llm_cap) if raw_llm_cap is not None else None,
            branch_ids=list(data.get("branch_ids") or []),
            winner_sandbox_id=data.get("winner_sandbox_id"),
            winner_receipt_id=data.get("winner_receipt_id"),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class RaceView:
    race: RaceRecord
    branches: list[Sandbox] = field(default_factory=list)
    total_compute_cost_usd: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RaceView:
        return cls(
            race=RaceRecord.from_dict(data.get("race") or {}),
            branches=[Sandbox.from_dict(b) for b in (data.get("branches") or [])],
            total_compute_cost_usd=float(data.get("total_compute_cost_usd", 0.0)),
        )


@dataclass(slots=True)
class RaceBranchDiff:
    sandbox_id: str
    state: str
    status_short: str
    diff_text: str
    truncated: bool = False
    name: str | None = None
    diff_source: str | None = None
    diff_sha256: str | None = None
    guest_reported_diff_sha256: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RaceBranchDiff:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            name=data.get("name"),
            state=str(data.get("state", "")),
            diff_source=data.get("diff_source"),
            diff_sha256=data.get("diff_sha256"),
            guest_reported_diff_sha256=data.get("guest_reported_diff_sha256"),
            status_short=str(data.get("status_short", "")),
            diff_text=str(data.get("diff_text", "")),
            truncated=bool(data.get("truncated", False)),
        )


@dataclass(slots=True)
class RaceDiffsResult:
    race_id: str
    path: str
    diffs: list[RaceBranchDiff] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RaceDiffsResult:
        return cls(
            race_id=str(data.get("race_id", "")),
            path=str(data.get("path", "/workspace")),
            diffs=[RaceBranchDiff.from_dict(d) for d in (data.get("diffs") or [])],
        )


@dataclass(slots=True)
class PromoteRaceResult:
    race: RaceRecord
    winner: Sandbox
    receipt: SignedExecutionReceipt | None = None
    reaped_sandbox_ids: list[str] = field(default_factory=list)
    failed_reap_sandbox_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PromoteRaceResult:
        raw_rcpt = data.get("receipt")
        return cls(
            race=RaceRecord.from_dict(data.get("race") or {}),
            winner=Sandbox.from_dict(data.get("winner") or {}),
            receipt=(
                SignedExecutionReceipt.from_dict(raw_rcpt)
                if isinstance(raw_rcpt, Mapping)
                else None
            ),
            reaped_sandbox_ids=list(data.get("reaped_sandbox_ids") or []),
            failed_reap_sandbox_ids=list(data.get("failed_reap_sandbox_ids") or []),
        )


@dataclass(slots=True)
class CancelRaceResult:
    race: RaceRecord | None = None
    race_id: str = ""
    deleted: bool = False
    purged: bool = False
    previous_status: str | None = None
    reaped_sandbox_ids: list[str] = field(default_factory=list)
    failed_reap_sandbox_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CancelRaceResult:
        raw_race = data.get("race")
        race = RaceRecord.from_dict(raw_race) if isinstance(raw_race, Mapping) else None
        race_id = str(data.get("race_id") or (race.id if race is not None else ""))
        return cls(
            race=race,
            race_id=race_id,
            deleted=bool(data.get("deleted", False)),
            purged=bool(data.get("purged", False)),
            previous_status=data.get("previous_status"),
            reaped_sandbox_ids=list(data.get("reaped_sandbox_ids") or []),
            failed_reap_sandbox_ids=list(data.get("failed_reap_sandbox_ids") or []),
        )


@dataclass(slots=True)
class StackMemberRecord:
    service_name: str
    sandbox_id: str
    node_id: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StackMemberRecord:
        return cls(
            service_name=str(data.get("service_name", "")),
            sandbox_id=str(data.get("sandbox_id", "")),
            node_id=str(data.get("node_id") or ""),
        )


@dataclass(slots=True)
class StackRecord:
    id: str
    org_id: str
    name: str
    vlan_id: str
    node_id: str
    parent_stack_id: str | None = None
    members: list[StackMemberRecord] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StackRecord:
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            vlan_id=str(data.get("vlan_id", "")),
            node_id=str(data.get("node_id", "")),
            parent_stack_id=data.get("parent_stack_id"),
            members=[StackMemberRecord.from_dict(m) for m in (data.get("members") or [])],
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class StackMemberView:
    service_name: str
    internal_hostname: str
    sandbox_id: str
    node_id: str = ""
    sandbox: Sandbox | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StackMemberView:
        raw_sbx = data.get("sandbox")
        return cls(
            service_name=str(data.get("service_name", "")),
            internal_hostname=str(data.get("internal_hostname", "")),
            sandbox_id=str(data.get("sandbox_id", "")),
            node_id=str(data.get("node_id") or ""),
            sandbox=Sandbox.from_dict(raw_sbx) if isinstance(raw_sbx, Mapping) else None,
        )


@dataclass(slots=True)
class StackView:
    stack: StackRecord
    members: list[StackMemberView] = field(default_factory=list)
    node_ids: list[str] = field(default_factory=list)
    multi_host: bool = False
    vlan: VlanView | None = None
    hibernated_sandbox_ids: list[str] = field(default_factory=list)
    woke_sandbox_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StackView:
        raw_vlan = data.get("vlan")
        return cls(
            stack=StackRecord.from_dict(data.get("stack") or {}),
            node_ids=list(data.get("node_ids") or []),
            multi_host=bool(data.get("multi_host", False)),
            vlan=VlanView.from_dict(raw_vlan) if isinstance(raw_vlan, Mapping) else None,
            members=[StackMemberView.from_dict(m) for m in (data.get("members") or [])],
            hibernated_sandbox_ids=list(data.get("hibernated_sandbox_ids") or []),
            woke_sandbox_ids=list(data.get("woke_sandbox_ids") or []),
        )


@dataclass(slots=True)
class StackServiceSpec:
    name: str
    size: str | None = None
    region: str | None = None
    nested_kvm: bool | None = None
    from_snapshot: str | None = None
    env: dict[str, str] | None = None
    network_policy: NetworkPolicy | Mapping[str, Any] | None = None
    volumes: list[VolumeMountSpec | Mapping[str, Any]] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name}
        if self.size is not None:
            out["size"] = self.size
        if self.region is not None:
            out["region"] = self.region
        if self.nested_kvm is not None:
            out["nested_kvm"] = bool(self.nested_kvm)
        if self.from_snapshot is not None:
            out["from_snapshot"] = self.from_snapshot
        if self.env is not None:
            out["env"] = dict(self.env)
        if self.network_policy is not None:
            out["network_policy"] = (
                self.network_policy.to_dict()
                if isinstance(self.network_policy, NetworkPolicy)
                else dict(self.network_policy)
            )
        if self.volumes is not None:
            out["volumes"] = [
                v.to_dict() if isinstance(v, VolumeMountSpec) else dict(v) for v in self.volumes
            ]
        return out


@dataclass(slots=True)
class VolumeRevisionView:
    revision: str
    source_sandbox_id: str | None = None
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VolumeRevisionView:
        return cls(
            revision=str(data.get("revision", "")),
            source_sandbox_id=data.get("source_sandbox_id"),
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(slots=True)
class VolumeView:
    id: str
    org_id: str
    name: str
    slug: str
    node_id: str
    region: str
    size_gib: int
    latest_revision: str
    revisions: list[VolumeRevisionView] = field(default_factory=list)
    tainted: bool = False
    dlp_action: str = "approval_hold"
    dlp_detect_pii: bool = True
    dlp_exempt_domains: list[str] = field(default_factory=list)
    dlp_canary_count: int = 0
    dlp_shingle_count: int = 0
    attached_sandbox_ids: list[str] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VolumeView:
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            slug=str(data.get("slug", "")),
            node_id=str(data.get("node_id", "")),
            region=str(data.get("region", "")),
            size_gib=int(data.get("size_gib", 0)),
            latest_revision=str(data.get("latest_revision", "")),
            revisions=[VolumeRevisionView.from_dict(r) for r in (data.get("revisions") or [])],
            tainted=bool(data.get("tainted", False)),
            dlp_action=str(data.get("dlp_action") or "approval_hold"),
            dlp_detect_pii=bool(data.get("dlp_detect_pii", True)),
            dlp_exempt_domains=list(data.get("dlp_exempt_domains") or []),
            dlp_canary_count=int(data.get("dlp_canary_count", 0) or 0),
            dlp_shingle_count=int(data.get("dlp_shingle_count", 0) or 0),
            attached_sandbox_ids=list(data.get("attached_sandbox_ids") or []),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class OAuthGrantView:
    id: str
    client_id: str
    client_name: str
    user_email: str
    org_id: str
    scopes: list[str] = field(default_factory=list)
    resource: str = ""
    created_at_unix: int = 0
    last_used_at_unix: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthGrantView:
        return cls(
            id=str(data.get("id", "")),
            client_id=str(data.get("client_id", "")),
            client_name=str(data.get("client_name", "")),
            user_email=str(data.get("user_email", "")),
            org_id=str(data.get("org_id", "")),
            scopes=list(data.get("scopes") or []),
            resource=str(data.get("resource", "")),
            created_at_unix=int(data.get("created_at_unix", 0)),
            last_used_at_unix=(
                int(data["last_used_at_unix"])
                if data.get("last_used_at_unix") is not None
                else None
            ),
        )


@dataclass(slots=True)
class RevokeOAuthGrantResult:
    revoked: bool
    id: str
    client_name: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RevokeOAuthGrantResult:
        return cls(
            revoked=bool(data.get("revoked", True)),
            id=str(data.get("id", "")),
            client_name=data.get("client_name"),
        )


@dataclass(slots=True)
class BillingSessionUrlResult:
    url: str
    session_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BillingSessionUrlResult:
        raw_url = (
            data.get("checkout_url")
            or data.get("portal_url")
            or data.get("url")
        )
        url = raw_url.strip() if isinstance(raw_url, str) else ""
        if not url:
            raise ValueError(
                "billing session response missing non-empty checkout_url, portal_url, or url"
            )
        return cls(
            url=url,
            session_id=data.get("session_id"),
        )


@dataclass(slots=True)
class ReceiptEgressTraceEntry:
    ts_unix: int
    proto: str
    action: str
    domain: str
    method: str = ""
    path: str = ""
    status_code: int = 0
    duration_ms: int = 0
    rule_id: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptEgressTraceEntry:
        return cls(
            ts_unix=int(data.get("ts_unix", 0) or 0),
            proto=str(data.get("proto") or ""),
            action=str(data.get("action") or ""),
            domain=str(data.get("domain") or ""),
            method=str(data.get("method") or ""),
            path=str(data.get("path") or ""),
            status_code=int(data.get("status_code", 0) or 0),
            duration_ms=int(data.get("duration_ms", 0) or 0),
            rule_id=str(data.get("rule_id") or ""),
        )


@dataclass(slots=True)
class ReceiptDebugArtifact:
    artifact_id: str
    node_id: str
    includes_ram: bool
    size_mib: int
    expires_at_unix: int
    console_url: str
    debug_cli: str
    failure_reason: str = ""
    exit_code: int | None = None
    recent_egress_trace: list[ReceiptEgressTraceEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptDebugArtifact:
        return cls(
            artifact_id=str(data.get("artifact_id") or ""),
            node_id=str(data.get("node_id") or ""),
            includes_ram=bool(data.get("includes_ram", False)),
            size_mib=int(data.get("size_mib", 0) or 0),
            failure_reason=str(data.get("failure_reason") or ""),
            exit_code=int(data["exit_code"]) if data.get("exit_code") is not None else None,
            expires_at_unix=int(data.get("expires_at_unix", 0) or 0),
            console_url=str(data.get("console_url") or ""),
            debug_cli=str(data.get("debug_cli") or ""),
            recent_egress_trace=[
                ReceiptEgressTraceEntry.from_dict(t)
                for t in (data.get("recent_egress_trace") or [])
                if isinstance(t, Mapping)
            ],
        )


@dataclass(slots=True)
class DebugArtifact:
    id: str
    org_id: str
    sandbox_id: str
    node_id: str
    includes_ram: bool
    size_mib: int
    vcpus: int
    memory_mib: int
    disk_gib: int
    nested_kvm: bool
    failure_reason: str
    expires_at_unix: int
    expired: bool
    console_url: str
    debug_cli: str
    created_at: str
    receipt_id: str | None = None
    exit_code: int | None = None
    recent_egress_trace: list[ReceiptEgressTraceEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DebugArtifact:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            receipt_id=data.get("receipt_id"),
            sandbox_id=str(data.get("sandbox_id") or ""),
            node_id=str(data.get("node_id") or ""),
            includes_ram=bool(data.get("includes_ram", False)),
            size_mib=int(data.get("size_mib", 0) or 0),
            vcpus=int(data.get("vcpus", 0) or 0),
            memory_mib=int(data.get("memory_mib", 0) or 0),
            disk_gib=int(data.get("disk_gib", 0) or 0),
            nested_kvm=bool(data.get("nested_kvm", False)),
            failure_reason=str(data.get("failure_reason") or ""),
            exit_code=int(data["exit_code"]) if data.get("exit_code") is not None else None,
            recent_egress_trace=[
                ReceiptEgressTraceEntry.from_dict(t)
                for t in (data.get("recent_egress_trace") or [])
                if isinstance(t, Mapping)
            ],
            expires_at_unix=int(data.get("expires_at_unix", 0) or 0),
            expired=bool(data.get("expired", False)),
            console_url=str(data.get("console_url") or ""),
            debug_cli=str(data.get("debug_cli") or ""),
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(slots=True)
class FreezeDebugResult:
    artifact: DebugArtifact
    receipt: SignedExecutionReceipt

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FreezeDebugResult:
        return cls(
            artifact=DebugArtifact.from_dict(data.get("artifact") or {}),
            receipt=SignedExecutionReceipt.from_dict(data.get("receipt") or {}),
        )


@dataclass(slots=True)
class DebugForkResult:
    sandbox: Sandbox
    artifact_id: str
    receipt_id: str | None = None
    fork_ms: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DebugForkResult:
        return cls(
            sandbox=Sandbox.from_dict(data.get("sandbox") or {}),
            artifact_id=str(data.get("artifact_id") or ""),
            receipt_id=data.get("receipt_id"),
            fork_ms=int(data.get("fork_ms", 0) or 0),
        )


@dataclass(slots=True)
class ResetDoomLoopResult:
    sandbox_id: str
    reset: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResetDoomLoopResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id") or ""),
            reset=bool(data.get("reset", False)),
        )


@dataclass(slots=True)
class SandboxCheckpoint:
    id: str
    org_id: str
    sandbox_id: str
    step_index: int
    trigger: str
    label: str
    includes_ram: bool
    size_mib: int
    zfs_snapshot_name: str
    created_at: str
    created_at_unix: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxCheckpoint:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            sandbox_id=str(data.get("sandbox_id") or ""),
            step_index=int(data.get("step_index", 0) or 0),
            trigger=str(data.get("trigger") or ""),
            label=str(data.get("label") or ""),
            includes_ram=bool(data.get("includes_ram", False)),
            size_mib=int(data.get("size_mib", 0) or 0),
            zfs_snapshot_name=str(data.get("zfs_snapshot_name") or ""),
            created_at=str(data.get("created_at") or ""),
            created_at_unix=int(data.get("created_at_unix", 0) or 0),
        )


@dataclass(slots=True)
class CreateCheckpointResult:
    checkpoint: SandboxCheckpoint
    capture_ms: int = 0
    evicted_checkpoint_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CreateCheckpointResult:
        return cls(
            checkpoint=SandboxCheckpoint.from_dict(data.get("checkpoint") or {}),
            capture_ms=int(data.get("capture_ms", 0) or 0),
            evicted_checkpoint_ids=list(data.get("evicted_checkpoint_ids") or []),
        )


@dataclass(slots=True)
class ListCheckpointsResult:
    sandbox_id: str
    rewind_buffer_size: int = 0
    auto_checkpoint_on_exec: bool = False
    checkpoints: list[SandboxCheckpoint] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ListCheckpointsResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id") or ""),
            rewind_buffer_size=int(data.get("rewind_buffer_size", 0) or 0),
            auto_checkpoint_on_exec=bool(data.get("auto_checkpoint_on_exec", False)),
            checkpoints=[
                SandboxCheckpoint.from_dict(c)
                for c in (data.get("checkpoints") or [])
                if isinstance(c, Mapping)
            ],
        )


@dataclass(slots=True)
class RewindResult:
    mode: str
    sandbox: Sandbox
    rewound_to_checkpoint_id: str
    rewind_ms: int = 0
    pruned_newer_checkpoint_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RewindResult:
        return cls(
            mode=str(data.get("mode") or "in_place"),
            sandbox=Sandbox.from_dict(data.get("sandbox") or {}),
            rewound_to_checkpoint_id=str(data.get("rewound_to_checkpoint_id") or ""),
            rewind_ms=int(data.get("rewind_ms", 0) or 0),
            pruned_newer_checkpoint_ids=list(data.get("pruned_newer_checkpoint_ids") or []),
        )


@dataclass(slots=True)
class EgressCassetteSummary:
    id: str
    org_id: str
    name: str
    description: str = ""
    source_sandbox_id: str | None = None
    domains: list[str] = field(default_factory=list)
    entry_count: int = 0
    size_bytes: int = 0
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EgressCassetteSummary:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            source_sandbox_id=data.get("source_sandbox_id"),
            domains=list(data.get("domains") or []),
            entry_count=int(data.get("entry_count", 0) or 0),
            size_bytes=int(data.get("size_bytes", 0) or 0),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class EgressCassetteDetail:
    id: str
    org_id: str
    name: str
    description: str = ""
    source_sandbox_id: str | None = None
    domains: list[str] = field(default_factory=list)
    entry_count: int = 0
    size_bytes: int = 0
    created_at: str = ""
    updated_at: str = ""
    entries: list[VcrEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EgressCassetteDetail:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            source_sandbox_id=data.get("source_sandbox_id"),
            domains=list(data.get("domains") or []),
            entry_count=int(data.get("entry_count", 0) or 0),
            size_bytes=int(data.get("size_bytes", 0) or 0),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
            entries=[
                VcrEntry.from_dict(e) for e in (data.get("entries") or []) if isinstance(e, Mapping)
            ],
        )


@dataclass(slots=True)
class FlushVcrResult:
    sandbox_id: str
    cassette_id: str
    flushed_entries: int = 0
    total_entries: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FlushVcrResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id") or ""),
            cassette_id=str(data.get("cassette_id") or ""),
            flushed_entries=int(data.get("flushed_entries", 0) or 0),
            total_entries=int(data.get("total_entries", 0) or 0),
        )


@dataclass(slots=True)
class TemplateVersionRecord:
    version: int
    snapshot_id: str
    r2_sandbox_id: str | None = None
    r2_snapshot_name: str | None = None
    delta_mib: int = 0
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TemplateVersionRecord:
        return cls(
            version=int(data.get("version", 0) or 0),
            snapshot_id=str(data.get("snapshot_id") or ""),
            r2_sandbox_id=data.get("r2_sandbox_id"),
            r2_snapshot_name=data.get("r2_snapshot_name"),
            delta_mib=int(data.get("delta_mib", 0) or 0),
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(slots=True)
class TemplateRecord:
    id: str
    org_id: str
    slug: str
    name: str
    description: str = ""
    base_image: str = "ubuntu-24.04"
    dockerfile: str = ""
    setup_script: str = ""
    env_vars: dict[str, str] = field(default_factory=dict)
    latest_version: int = 0
    latest_snapshot_id: str | None = None
    r2_sandbox_id: str | None = None
    r2_snapshot_name: str | None = None
    build_status: str = "pending"
    build_log: str = ""
    build_error: str | None = None
    warm_pool_size: int = 0
    warm_pool_tier: str = "micro"
    versions: list[TemplateVersionRecord] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TemplateRecord:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            slug=str(data.get("slug") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            base_image=str(data.get("base_image") or "ubuntu-24.04"),
            dockerfile=str(data.get("dockerfile") or ""),
            setup_script=str(data.get("setup_script") or ""),
            env_vars={str(k): str(v) for k, v in (data.get("env_vars") or {}).items()},
            latest_version=int(data.get("latest_version", 0) or 0),
            latest_snapshot_id=data.get("latest_snapshot_id"),
            r2_sandbox_id=data.get("r2_sandbox_id"),
            r2_snapshot_name=data.get("r2_snapshot_name"),
            build_status=str(data.get("build_status") or "pending"),
            build_log=str(data.get("build_log") or ""),
            build_error=data.get("build_error"),
            warm_pool_size=int(data.get("warm_pool_size", 0) or 0),
            warm_pool_tier=str(data.get("warm_pool_tier") or "micro"),
            versions=[
                TemplateVersionRecord.from_dict(v)
                for v in (data.get("versions") or [])
                if isinstance(v, Mapping)
            ],
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(slots=True)
class OfficialTemplateView:
    id: str
    slug: str
    name: str
    description: str = ""
    base_image: str = "ubuntu-24.04"
    official: bool = True
    is_default: bool = False
    default_size: str = "default"
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OfficialTemplateView:
        return cls(
            id=str(data.get("id") or ""),
            slug=str(data.get("slug") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            base_image=str(data.get("base_image") or "ubuntu-24.04"),
            official=bool(data.get("official", True)),
            is_default=bool(data.get("is_default", False)),
            default_size=str(data.get("default_size") or "default"),
            tags=list(data.get("tags") or []),
        )


@dataclass(slots=True)
class ListTemplatesResult:
    templates: list[TemplateRecord] = field(default_factory=list)
    official_templates: list[OfficialTemplateView] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ListTemplatesResult:
        return cls(
            templates=[
                TemplateRecord.from_dict(t)
                for t in (data.get("templates") or [])
                if isinstance(t, Mapping)
            ],
            official_templates=[
                OfficialTemplateView.from_dict(t)
                for t in (data.get("official_templates") or [])
                if isinstance(t, Mapping)
            ],
        )


@dataclass(slots=True)
class GetTemplateResult:
    template: TemplateRecord | OfficialTemplateView
    official: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GetTemplateResult:
        official = bool(data.get("official", False))
        raw = data.get("template") or {}
        tpl: TemplateRecord | OfficialTemplateView = (
            OfficialTemplateView.from_dict(raw) if official else TemplateRecord.from_dict(raw)
        )
        return cls(template=tpl, official=official)


@dataclass(slots=True)
class SlackApprovalIntegrationView:
    configured: bool = False
    enabled: bool = False
    channel_id: str = ""
    workspace_name: str = ""
    bot_token_preview: str = ""
    signing_secret_preview: str = ""
    last_notified_at: str | None = None
    last_error: str | None = None
    created_at: str | None = None
    updated_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SlackApprovalIntegrationView:
        return cls(
            configured=bool(data.get("configured", False)),
            enabled=bool(data.get("enabled", False)),
            channel_id=str(data.get("channel_id") or ""),
            workspace_name=str(data.get("workspace_name") or ""),
            bot_token_preview=str(data.get("bot_token_preview") or ""),
            signing_secret_preview=str(data.get("signing_secret_preview") or ""),
            last_notified_at=data.get("last_notified_at"),
            last_error=data.get("last_error"),
            created_at=data.get("created_at"),
            updated_at=data.get("updated_at"),
        )


@dataclass(slots=True)
class SlackApprovalsResult:
    integration: SlackApprovalIntegrationView
    interact_url: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SlackApprovalsResult:
        return cls(
            integration=SlackApprovalIntegrationView.from_dict(data.get("integration") or {}),
            interact_url=str(data.get("interact_url") or ""),
        )


@dataclass(slots=True)
class TestSlackApprovalsResult:
    ok: bool = False
    channel_id: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TestSlackApprovalsResult:
        return cls(
            ok=bool(data.get("ok", False)),
            channel_id=str(data.get("channel_id") or ""),
        )


@dataclass(slots=True)
class NamedSandboxResult:
    sandbox: Sandbox
    created: bool = False
    woken: bool = False
    wake_ms: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NamedSandboxResult:
        return cls(
            sandbox=Sandbox.from_dict(data.get("sandbox") or {}),
            created=bool(data.get("created", False)),
            woken=bool(data.get("woken", False)),
            wake_ms=int(data.get("wake_ms", 0) or 0),
        )


@dataclass(slots=True)
class OtelExporterConfig:
    configured: bool = False
    enabled: bool = False
    endpoint_url: str = ""
    header_keys: list[str] = field(default_factory=list)
    headers_preview: dict[str, str] = field(default_factory=dict)
    auth_secret_ref: str | None = None
    include_events: list[str] = field(default_factory=list)
    available_events: list[str] = field(default_factory=list)
    plan_eligible: bool = False
    exported_count: int = 0
    dropped_count: int = 0
    last_exported_at: str | None = None
    last_error: str | None = None
    created_at: str | None = None
    updated_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OtelExporterConfig:
        raw_preview = data.get("headers_preview")
        preview = (
            {str(k): str(v) for k, v in raw_preview.items()}
            if isinstance(raw_preview, Mapping)
            else {}
        )
        return cls(
            configured=bool(data.get("configured", False)),
            enabled=bool(data.get("enabled", False)),
            endpoint_url=str(data.get("endpoint_url") or ""),
            header_keys=[str(k) for k in (data.get("header_keys") or [])],
            headers_preview=preview,
            auth_secret_ref=data.get("auth_secret_ref"),
            include_events=[str(e) for e in (data.get("include_events") or [])],
            available_events=[str(e) for e in (data.get("available_events") or [])],
            plan_eligible=bool(data.get("plan_eligible", False)),
            exported_count=int(data.get("exported_count", 0) or 0),
            dropped_count=int(data.get("dropped_count", 0) or 0),
            last_exported_at=data.get("last_exported_at"),
            last_error=data.get("last_error"),
            created_at=data.get("created_at"),
            updated_at=data.get("updated_at"),
        )


@dataclass(slots=True)
class OtelTestResult:
    delivered: bool = False
    endpoint_url: str = ""
    http_status: int | None = None
    latency_ms: int = 0
    trace_id: str = ""
    span_id: str = ""
    error: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OtelTestResult:
        raw_status = data.get("http_status")
        return cls(
            delivered=bool(data.get("delivered", False)),
            endpoint_url=str(data.get("endpoint_url") or ""),
            http_status=int(raw_status) if raw_status is not None else None,
            latency_ms=int(data.get("latency_ms", 0) or 0),
            trace_id=str(data.get("trace_id") or ""),
            span_id=str(data.get("span_id") or ""),
            error=data.get("error"),
        )


@dataclass(slots=True)
class EvalTaskInput:
    command: str
    id: str | None = None
    name: str | None = None
    grade_command: str | None = None
    env: dict[str, str] | None = None
    timeout_secs: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"command": self.command}
        if self.id is not None:
            out["id"] = self.id
        if self.name is not None:
            out["name"] = self.name
        if self.grade_command is not None:
            out["grade_command"] = self.grade_command
        if self.env is not None:
            out["env"] = dict(self.env)
        if self.timeout_secs is not None:
            out["timeout_secs"] = int(self.timeout_secs)
        return out


@dataclass(slots=True)
class EvalConfigRecord:
    size: str
    region: str
    max_concurrency: int = 4
    timeout_secs: int = 300
    freeze_on_failure: bool = False
    template: str | None = None
    from_snapshot: str | None = None
    volumes: list[VolumeMountSpec] = field(default_factory=list)
    cassette_id: str | None = None
    vcr_on_miss: str | None = None
    network_policy: NetworkPolicy | None = None
    max_llm_spend_usd: float | None = None
    labels: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalConfigRecord:
        raw_pol = data.get("network_policy")
        raw_cap = data.get("max_llm_spend_usd")
        raw_labels = data.get("labels")
        labels = (
            {str(k): str(v) for k, v in raw_labels.items()}
            if isinstance(raw_labels, Mapping)
            else {}
        )
        return cls(
            size=str(data.get("size") or "default"),
            region=str(data.get("region") or ""),
            template=data.get("template"),
            from_snapshot=data.get("from_snapshot"),
            volumes=[
                VolumeMountSpec(
                    volume=str(v.get("volume") or ""),
                    mount_path=str(v.get("mount_path") or ""),
                    revision=v.get("revision"),
                    read_only=bool(v.get("read_only", False)),
                )
                for v in (data.get("volumes") or [])
                if isinstance(v, Mapping)
            ],
            cassette_id=data.get("cassette_id"),
            vcr_on_miss=data.get("vcr_on_miss"),
            network_policy=NetworkPolicy.from_dict(raw_pol) if isinstance(raw_pol, Mapping) else None,
            max_llm_spend_usd=float(raw_cap) if raw_cap is not None else None,
            max_concurrency=int(data.get("max_concurrency", 4) or 4),
            timeout_secs=int(data.get("timeout_secs", 300) or 300),
            freeze_on_failure=bool(data.get("freeze_on_failure", False)),
            labels=labels,
        )


@dataclass(slots=True)
class EvalTaskResultRecord:
    id: str
    command: str
    status: str
    name: str | None = None
    grade_command: str | None = None
    sandbox_id: str | None = None
    exit_code: int | None = None
    grade_exit_code: int | None = None
    duration_ms: int = 0
    stdout_tail: str = ""
    stderr_tail: str = ""
    compute_cost_usd: float = 0.0
    llm_spend_usd: float = 0.0
    receipt_id: str | None = None
    debug_artifact_id: str | None = None
    error: str | None = None
    started_at: str | None = None
    finished_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalTaskResultRecord:
        raw_ec = data.get("exit_code")
        raw_gec = data.get("grade_exit_code")
        return cls(
            id=str(data.get("id") or ""),
            name=data.get("name"),
            command=str(data.get("command") or ""),
            grade_command=data.get("grade_command"),
            status=str(data.get("status") or ""),
            sandbox_id=data.get("sandbox_id"),
            exit_code=int(raw_ec) if raw_ec is not None else None,
            grade_exit_code=int(raw_gec) if raw_gec is not None else None,
            duration_ms=int(data.get("duration_ms", 0) or 0),
            stdout_tail=str(data.get("stdout_tail") or ""),
            stderr_tail=str(data.get("stderr_tail") or ""),
            compute_cost_usd=float(data.get("compute_cost_usd", 0.0) or 0.0),
            llm_spend_usd=float(data.get("llm_spend_usd", 0.0) or 0.0),
            receipt_id=data.get("receipt_id"),
            debug_artifact_id=data.get("debug_artifact_id"),
            error=data.get("error"),
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
        )


@dataclass(slots=True)
class EvalSummaryRecord:
    total_tasks: int = 0
    completed_tasks: int = 0
    passed_tasks: int = 0
    failed_tasks: int = 0
    cancelled_tasks: int = 0
    pass_rate: float = 0.0
    total_compute_cost_usd: float = 0.0
    total_llm_spend_usd: float = 0.0
    total_duration_ms: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalSummaryRecord:
        return cls(
            total_tasks=int(data.get("total_tasks", 0) or 0),
            completed_tasks=int(data.get("completed_tasks", 0) or 0),
            passed_tasks=int(data.get("passed_tasks", 0) or 0),
            failed_tasks=int(data.get("failed_tasks", 0) or 0),
            cancelled_tasks=int(data.get("cancelled_tasks", 0) or 0),
            pass_rate=float(data.get("pass_rate", 0.0) or 0.0),
            total_compute_cost_usd=float(data.get("total_compute_cost_usd", 0.0) or 0.0),
            total_llm_spend_usd=float(data.get("total_llm_spend_usd", 0.0) or 0.0),
            total_duration_ms=int(data.get("total_duration_ms", 0) or 0),
        )


@dataclass(slots=True)
class EvalRunRecord:
    id: str
    org_id: str
    name: str
    status: str
    config: EvalConfigRecord
    tasks: list[EvalTaskResultRecord] = field(default_factory=list)
    summary: EvalSummaryRecord = field(default_factory=EvalSummaryRecord)
    created_at: str = ""
    updated_at: str = ""
    finished_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalRunRecord:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            name=str(data.get("name") or ""),
            status=str(data.get("status") or ""),
            config=EvalConfigRecord.from_dict(data.get("config") or {}),
            tasks=[
                EvalTaskResultRecord.from_dict(t)
                for t in (data.get("tasks") or [])
                if isinstance(t, Mapping)
            ],
            summary=EvalSummaryRecord.from_dict(data.get("summary") or {}),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
            finished_at=data.get("finished_at"),
        )


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    return int(value)


def _as_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    return int(value)


@dataclass(slots=True)
class ProcedureCapability:
    kind: str
    domain: str
    methods: list[str] = field(default_factory=list)
    path_prefix: str = ""
    secret_ref: str | None = None
    header_name: str | None = None
    header_prefix: str | None = None
    target_name: str | None = None
    description: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "domain": self.domain,
            "methods": list(self.methods),
            "path_prefix": self.path_prefix,
        }
        if self.secret_ref is not None:
            out["secret_ref"] = self.secret_ref
        if self.header_name is not None:
            out["header_name"] = self.header_name
        if self.header_prefix is not None:
            out["header_prefix"] = self.header_prefix
        if self.target_name is not None:
            out["target_name"] = self.target_name
        if self.description is not None:
            out["description"] = self.description
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureCapability:
        raw_methods = data.get("methods")
        if isinstance(raw_methods, list):
            methods = [str(m) for m in raw_methods]
        elif data.get("method"):
            methods = [str(data["method"])]
        else:
            methods = []
        return cls(
            kind=str(data.get("kind") or "read"),
            domain=str(data.get("domain") or ""),
            methods=methods,
            path_prefix=str(data.get("path_prefix") or ""),
            secret_ref=data.get("secret_ref"),
            header_name=data.get("header_name"),
            header_prefix=data.get("header_prefix"),
            target_name=data.get("target_name"),
            description=data.get("description"),
        )


@dataclass(slots=True)
class ProcedureHttpMock:
    method: str
    domain: str
    path_prefix: str = ""
    status_code: int = 200
    body: Any = None
    phase: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "method": self.method,
            "domain": self.domain,
            "path_prefix": self.path_prefix,
            "status_code": int(self.status_code),
            "body": self.body,
        }
        if self.phase is not None:
            out["phase"] = self.phase
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureHttpMock:
        return cls(
            method=str(data.get("method") or "GET"),
            domain=str(data.get("domain") or ""),
            path_prefix=str(data.get("path_prefix") or ""),
            status_code=_as_int(data.get("status_code"), 200),
            body=data.get("body"),
            phase=data.get("phase"),
        )


@dataclass(slots=True)
class AuthorityFixtureGrant:
    source_id: str | None = None
    source_slug: str | None = None
    event_type: str | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    expires_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"facts": dict(self.facts)}
        if self.source_id is not None:
            out["source_id"] = self.source_id
        if self.source_slug is not None:
            out["source_slug"] = self.source_slug
        if self.event_type is not None:
            out["event_type"] = self.event_type
        if self.expires_at is not None:
            out["expires_at"] = int(self.expires_at)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityFixtureGrant:
        raw_facts = data.get("facts")
        return cls(
            source_id=data.get("source_id"),
            source_slug=data.get("source_slug"),
            event_type=data.get("event_type"),
            facts=dict(raw_facts) if isinstance(raw_facts, Mapping) else {},
            expires_at=_opt_int(data.get("expires_at")),
        )


@dataclass(slots=True)
class ProcedureFixture:
    name: str
    input: dict[str, Any] = field(default_factory=dict)
    kind: str = "golden"
    expected_status: str | None = None
    expected_decision: str | None = None
    http_mocks: list[ProcedureHttpMock] = field(default_factory=list)
    authority_grant: AuthorityFixtureGrant | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "input": dict(self.input),
            "http_mocks": [
                m.to_dict() if isinstance(m, ProcedureHttpMock) else dict(m)
                for m in self.http_mocks
            ],
        }
        if self.expected_status is not None:
            out["expected_status"] = self.expected_status
        if self.expected_decision is not None:
            out["expected_decision"] = self.expected_decision
        if self.authority_grant is not None:
            out["authority_grant"] = (
                self.authority_grant.to_dict()
                if isinstance(self.authority_grant, AuthorityFixtureGrant)
                else dict(self.authority_grant)
            )
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureFixture:
        raw_input = data.get("input")
        raw_grant = data.get("authority_grant")
        return cls(
            name=str(data.get("name") or ""),
            kind=str(data.get("kind") or "golden"),
            input=dict(raw_input) if isinstance(raw_input, Mapping) else {},
            expected_status=data.get("expected_status"),
            expected_decision=data.get("expected_decision"),
            http_mocks=[
                ProcedureHttpMock.from_dict(m)
                for m in (data.get("http_mocks") or [])
                if isinstance(m, Mapping)
            ],
            authority_grant=(
                AuthorityFixtureGrant.from_dict(raw_grant)
                if isinstance(raw_grant, Mapping)
                else None
            ),
        )


@dataclass(slots=True)
class ProcedurePolicy:
    auto_approve_max: int | None = None
    policy_field: str | None = None
    daily_value_cap: int | None = None
    max_pending_approvals: int | None = None
    rate_limit_per_hour: int | None = None
    concurrency_limit: int | None = None
    concurrency_key: str | None = None
    max_phase_duration_secs: int | None = None
    approval_timeout_secs: int | None = None
    require_approval_always: bool = False
    allowed_caller_key_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "require_approval_always": bool(self.require_approval_always),
            "allowed_caller_key_ids": list(self.allowed_caller_key_ids),
        }
        if self.auto_approve_max is not None:
            out["auto_approve_max"] = int(self.auto_approve_max)
        if self.policy_field is not None:
            out["policy_field"] = self.policy_field
        if self.daily_value_cap is not None:
            out["daily_value_cap"] = int(self.daily_value_cap)
        if self.max_pending_approvals is not None:
            out["max_pending_approvals"] = int(self.max_pending_approvals)
        if self.rate_limit_per_hour is not None:
            out["rate_limit_per_hour"] = int(self.rate_limit_per_hour)
        if self.concurrency_limit is not None:
            out["concurrency_limit"] = int(self.concurrency_limit)
        if self.concurrency_key is not None:
            out["concurrency_key"] = self.concurrency_key
        if self.max_phase_duration_secs is not None:
            out["max_phase_duration_secs"] = int(self.max_phase_duration_secs)
        if self.approval_timeout_secs is not None:
            out["approval_timeout_secs"] = int(self.approval_timeout_secs)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedurePolicy:
        return cls(
            auto_approve_max=_opt_int(data.get("auto_approve_max")),
            policy_field=data.get("policy_field"),
            daily_value_cap=_opt_int(data.get("daily_value_cap")),
            max_pending_approvals=_opt_int(data.get("max_pending_approvals")),
            rate_limit_per_hour=_opt_int(data.get("rate_limit_per_hour")),
            concurrency_limit=_opt_int(data.get("concurrency_limit")),
            concurrency_key=data.get("concurrency_key"),
            max_phase_duration_secs=_opt_int(data.get("max_phase_duration_secs")),
            approval_timeout_secs=_opt_int(data.get("approval_timeout_secs")),
            require_approval_always=bool(data.get("require_approval_always", False)),
            allowed_caller_key_ids=[str(k) for k in (data.get("allowed_caller_key_ids") or [])],
        )


@dataclass(slots=True)
class ProcedurePinnedTest:
    name: str
    input: dict[str, Any] = field(default_factory=dict)
    expected_status: str = ""
    id: str | None = None
    expected_decision: str | None = None
    simulate_decision: str | None = None
    simulate_drift: bool = False
    created_at: int | None = None
    created_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "input": dict(self.input),
            "expected_status": self.expected_status,
            "simulate_drift": bool(self.simulate_drift),
        }
        if self.id is not None:
            out["id"] = self.id
        if self.expected_decision is not None:
            out["expected_decision"] = self.expected_decision
        if self.simulate_decision is not None:
            out["simulate_decision"] = self.simulate_decision
        if self.created_at is not None:
            out["created_at"] = int(self.created_at)
        if self.created_by is not None:
            out["created_by"] = self.created_by
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedurePinnedTest:
        raw_input = data.get("input")
        return cls(
            id=data.get("id"),
            name=str(data.get("name") or ""),
            input=dict(raw_input) if isinstance(raw_input, Mapping) else {},
            expected_status=str(data.get("expected_status") or ""),
            expected_decision=data.get("expected_decision"),
            simulate_decision=data.get("simulate_decision"),
            simulate_drift=bool(data.get("simulate_drift", False)),
            created_at=_opt_int(data.get("created_at")),
            created_by=data.get("created_by"),
        )


@dataclass(slots=True)
class ProcedureSingleSimResult:
    name: str
    category: str
    passed: bool
    status: str
    plan: dict[str, Any] | None = None
    output: dict[str, Any] | None = None
    error: str | None = None
    traces: list[dict[str, Any]] = field(default_factory=list)
    host_verified_facts: list[Any] = field(default_factory=list)
    untrusted_claims: list[Any] = field(default_factory=list)
    effects: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "passed": bool(self.passed),
            "status": self.status,
            "plan": dict(self.plan) if isinstance(self.plan, Mapping) else self.plan,
            "output": dict(self.output) if isinstance(self.output, Mapping) else self.output,
            "error": self.error,
            "traces": [dict(t) if isinstance(t, Mapping) else t for t in self.traces],
            "host_verified_facts": list(self.host_verified_facts),
            "untrusted_claims": list(self.untrusted_claims),
            "effects": [dict(e) if isinstance(e, Mapping) else e for e in self.effects],
            "duration_ms": int(self.duration_ms),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureSingleSimResult:
        raw_plan = data.get("plan")
        raw_output = data.get("output")
        return cls(
            name=str(data.get("name") or ""),
            category=str(data.get("category") or ""),
            passed=bool(data.get("passed", False)),
            status=str(data.get("status") or ""),
            plan=dict(raw_plan) if isinstance(raw_plan, Mapping) else None,
            output=dict(raw_output) if isinstance(raw_output, Mapping) else None,
            error=data.get("error"),
            traces=[
                dict(t) if isinstance(t, Mapping) else {"value": t}
                for t in (data.get("traces") or [])
            ],
            host_verified_facts=list(data.get("host_verified_facts") or []),
            untrusted_claims=list(data.get("untrusted_claims") or []),
            effects=[
                dict(e) if isinstance(e, Mapping) else {"value": e}
                for e in (data.get("effects") or [])
            ],
            duration_ms=_as_int(data.get("duration_ms"), 0),
        )


@dataclass(slots=True)
class ProcedureSimulationReport:
    passed: bool
    build_ok: bool
    static_checks_ok: bool
    static_issues: list[Any] = field(default_factory=list)
    golden_passed: int = 0
    golden_total: int = 0
    adversarial_passed: int = 0
    adversarial_total: int = 0
    approval_branches_passed: int = 0
    approval_branches_total: int = 0
    pinned_passed: int = 0
    pinned_total: int = 0
    observed_capabilities: list[ProcedureCapability] = field(default_factory=list)
    untested_capabilities: list[Any] = field(default_factory=list)
    cases: list[ProcedureSingleSimResult] = field(default_factory=list)
    behavioral_diff: list[Any] = field(default_factory=list)
    simulated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": bool(self.passed),
            "build_ok": bool(self.build_ok),
            "static_checks_ok": bool(self.static_checks_ok),
            "static_issues": list(self.static_issues),
            "golden_passed": int(self.golden_passed),
            "golden_total": int(self.golden_total),
            "adversarial_passed": int(self.adversarial_passed),
            "adversarial_total": int(self.adversarial_total),
            "approval_branches_passed": int(self.approval_branches_passed),
            "approval_branches_total": int(self.approval_branches_total),
            "pinned_passed": int(self.pinned_passed),
            "pinned_total": int(self.pinned_total),
            "observed_capabilities": [
                c.to_dict() if isinstance(c, ProcedureCapability) else c
                for c in self.observed_capabilities
            ],
            "untested_capabilities": [
                c.to_dict() if isinstance(c, ProcedureCapability) else c
                for c in self.untested_capabilities
            ],
            "cases": [
                c.to_dict() if isinstance(c, ProcedureSingleSimResult) else c
                for c in self.cases
            ],
            "behavioral_diff": list(self.behavioral_diff),
            "simulated_at": int(self.simulated_at),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureSimulationReport:
        return cls(
            passed=bool(data.get("passed", False)),
            build_ok=bool(data.get("build_ok", False)),
            static_checks_ok=bool(data.get("static_checks_ok", False)),
            static_issues=list(data.get("static_issues") or []),
            golden_passed=_as_int(data.get("golden_passed"), 0),
            golden_total=_as_int(data.get("golden_total"), 0),
            adversarial_passed=_as_int(data.get("adversarial_passed"), 0),
            adversarial_total=_as_int(data.get("adversarial_total"), 0),
            approval_branches_passed=_as_int(data.get("approval_branches_passed"), 0),
            approval_branches_total=_as_int(data.get("approval_branches_total"), 0),
            pinned_passed=_as_int(data.get("pinned_passed"), 0),
            pinned_total=_as_int(data.get("pinned_total"), 0),
            observed_capabilities=[
                ProcedureCapability.from_dict(c)
                for c in (data.get("observed_capabilities") or [])
                if isinstance(c, Mapping)
            ],
            untested_capabilities=[
                ProcedureCapability.from_dict(c) if isinstance(c, Mapping) else c
                for c in (data.get("untested_capabilities") or [])
            ],
            cases=[
                ProcedureSingleSimResult.from_dict(c)
                for c in (data.get("cases") or [])
                if isinstance(c, Mapping)
            ],
            behavioral_diff=list(data.get("behavioral_diff") or []),
            simulated_at=_as_int(data.get("simulated_at"), 0),
        )


@dataclass(slots=True)
class ProcedureRecord:
    id: str
    org_id: str
    slug: str
    name: str
    description: str = ""
    status: str = "draft"
    active_revision: int | None = None
    latest_revision: int = 0
    policy: ProcedurePolicy = field(default_factory=ProcedurePolicy)
    pinned_tests: list[ProcedurePinnedTest] = field(default_factory=list)
    invocation_count: int = 0
    pending_approvals_count: int = 0
    created_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "org_id": self.org_id,
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "status": self.status,
            "active_revision": self.active_revision,
            "latest_revision": int(self.latest_revision),
            "policy": self.policy.to_dict(),
            "pinned_tests": [t.to_dict() for t in self.pinned_tests],
            "invocation_count": int(self.invocation_count),
            "pending_approvals_count": int(self.pending_approvals_count),
            "created_at": int(self.created_at),
            "updated_at": int(self.updated_at),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureRecord:
        raw_pol = data.get("policy")
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            slug=str(data.get("slug") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            status=str(data.get("status") or "draft"),
            active_revision=_opt_int(data.get("active_revision")),
            latest_revision=_as_int(data.get("latest_revision"), 0),
            policy=(
                ProcedurePolicy.from_dict(raw_pol)
                if isinstance(raw_pol, Mapping)
                else ProcedurePolicy()
            ),
            pinned_tests=[
                ProcedurePinnedTest.from_dict(t)
                for t in (data.get("pinned_tests") or [])
                if isinstance(t, Mapping)
            ],
            invocation_count=_as_int(data.get("invocation_count"), 0),
            pending_approvals_count=_as_int(data.get("pending_approvals_count"), 0),
            created_at=_as_int(data.get("created_at"), 0),
            updated_at=_as_int(data.get("updated_at"), 0),
        )


@dataclass(slots=True)
class ProcedureRevisionRecord:
    id: str
    procedure_id: str
    revision: int
    status: str = "draft"
    summary: str = ""
    source_go: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    requested_capabilities: list[ProcedureCapability] = field(default_factory=list)
    authorized_capabilities: list[ProcedureCapability] = field(default_factory=list)
    fixtures: list[ProcedureFixture] = field(default_factory=list)
    authority: ProcedureAuthorityConfig | None = None
    artifact_sha256: str | None = None
    manifest_sha256: str | None = None
    approved_artifact_sha256: str | None = None
    approved_manifest_sha256: str | None = None
    simulation: ProcedureSimulationReport | None = None
    review_note: str | None = None
    approved_by: str | None = None
    approved_at: int | None = None
    created_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "procedure_id": self.procedure_id,
            "revision": int(self.revision),
            "status": self.status,
            "summary": self.summary,
            "source_go": self.source_go,
            "input_schema": dict(self.input_schema),
            "output_schema": dict(self.output_schema),
            "requested_capabilities": [c.to_dict() for c in self.requested_capabilities],
            "authorized_capabilities": [c.to_dict() for c in self.authorized_capabilities],
            "fixtures": [f.to_dict() for f in self.fixtures],
            "artifact_sha256": self.artifact_sha256,
            "manifest_sha256": self.manifest_sha256,
            "simulation": self.simulation.to_dict() if self.simulation is not None else None,
            "review_note": self.review_note,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "created_at": int(self.created_at),
            "updated_at": int(self.updated_at),
        }
        if self.authority is not None:
            out["authority"] = self.authority.to_dict()
        if self.approved_artifact_sha256 is not None:
            out["approved_artifact_sha256"] = self.approved_artifact_sha256
        if self.approved_manifest_sha256 is not None:
            out["approved_manifest_sha256"] = self.approved_manifest_sha256
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureRevisionRecord:
        raw_in = data.get("input_schema")
        raw_out = data.get("output_schema")
        raw_sim = data.get("simulation")
        raw_auth = data.get("authority")
        return cls(
            id=str(data.get("id") or ""),
            procedure_id=str(data.get("procedure_id") or ""),
            revision=_as_int(data.get("revision"), 0),
            status=str(data.get("status") or "draft"),
            summary=str(data.get("summary") or ""),
            source_go=str(data.get("source_go") or ""),
            input_schema=dict(raw_in) if isinstance(raw_in, Mapping) else {},
            output_schema=dict(raw_out) if isinstance(raw_out, Mapping) else {},
            requested_capabilities=[
                ProcedureCapability.from_dict(c)
                for c in (data.get("requested_capabilities") or [])
                if isinstance(c, Mapping)
            ],
            authorized_capabilities=[
                ProcedureCapability.from_dict(c)
                for c in (data.get("authorized_capabilities") or [])
                if isinstance(c, Mapping)
            ],
            fixtures=[
                ProcedureFixture.from_dict(f)
                for f in (data.get("fixtures") or [])
                if isinstance(f, Mapping)
            ],
            authority=(
                ProcedureAuthorityConfig.from_dict(raw_auth)
                if isinstance(raw_auth, Mapping)
                else None
            ),
            artifact_sha256=data.get("artifact_sha256"),
            manifest_sha256=data.get("manifest_sha256"),
            approved_artifact_sha256=data.get("approved_artifact_sha256"),
            approved_manifest_sha256=data.get("approved_manifest_sha256"),
            simulation=(
                ProcedureSimulationReport.from_dict(raw_sim)
                if isinstance(raw_sim, Mapping)
                else None
            ),
            review_note=data.get("review_note"),
            approved_by=data.get("approved_by"),
            approved_at=_opt_int(data.get("approved_at")),
            created_at=_as_int(data.get("created_at"), 0),
            updated_at=_as_int(data.get("updated_at"), 0),
        )


@dataclass(slots=True)
class ProcedureInvocationRecord:
    invocation_id: str
    procedure_id: str
    procedure_slug: str = ""
    org_id: str = ""
    revision: int = 0
    manifest_sha256: str | None = None
    caller_key_id: str | None = None
    idempotency_key: str | None = None
    input_sha256: str | None = None
    input: dict[str, Any] = field(default_factory=dict)
    status: str = ""
    plan: dict[str, Any] | None = None
    plan_hash: str | None = None
    plan_summary: str | None = None
    policy_fields: dict[str, Any] | None = None
    approval: dict[str, Any] | None = None
    effects: list[dict[str, Any]] = field(default_factory=list)
    outbox: list[dict[str, Any]] = field(default_factory=list)
    output: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    authority: ProcedureInvocationAuthority | None = None
    receipt_id: str | None = None
    plan_duration_ms: int | None = None
    execute_duration_ms: int | None = None
    created_at: int = 0
    updated_at: int = 0
    completed_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "invocation_id": self.invocation_id,
            "procedure_id": self.procedure_id,
            "procedure_slug": self.procedure_slug,
            "org_id": self.org_id,
            "revision": int(self.revision),
            "manifest_sha256": self.manifest_sha256,
            "caller_key_id": self.caller_key_id,
            "idempotency_key": self.idempotency_key,
            "input_sha256": self.input_sha256,
            "input": dict(self.input),
            "status": self.status,
            "plan": dict(self.plan) if isinstance(self.plan, Mapping) else self.plan,
            "plan_hash": self.plan_hash,
            "plan_summary": self.plan_summary,
            "policy_fields": (
                dict(self.policy_fields)
                if isinstance(self.policy_fields, Mapping)
                else self.policy_fields
            ),
            "approval": dict(self.approval) if isinstance(self.approval, Mapping) else self.approval,
            "effects": [dict(e) if isinstance(e, Mapping) else e for e in self.effects],
            "outbox": [dict(o) if isinstance(o, Mapping) else o for o in self.outbox],
            "output": dict(self.output) if isinstance(self.output, Mapping) else self.output,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "receipt_id": self.receipt_id,
            "plan_duration_ms": self.plan_duration_ms,
            "execute_duration_ms": self.execute_duration_ms,
            "created_at": int(self.created_at),
            "updated_at": int(self.updated_at),
            "completed_at": self.completed_at,
        }
        if self.authority is not None:
            out["authority"] = self.authority.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureInvocationRecord:
        raw_input = data.get("input")
        raw_plan = data.get("plan")
        raw_policy_fields = data.get("policy_fields")
        raw_approval = data.get("approval")
        raw_output = data.get("output")
        raw_authority = data.get("authority")
        return cls(
            invocation_id=str(data.get("invocation_id") or data.get("id") or ""),
            procedure_id=str(data.get("procedure_id") or ""),
            procedure_slug=str(data.get("procedure_slug") or ""),
            org_id=str(data.get("org_id") or ""),
            revision=_as_int(data.get("revision"), 0),
            manifest_sha256=data.get("manifest_sha256"),
            caller_key_id=data.get("caller_key_id"),
            idempotency_key=data.get("idempotency_key"),
            input_sha256=data.get("input_sha256"),
            input=dict(raw_input) if isinstance(raw_input, Mapping) else {},
            status=str(data.get("status") or ""),
            plan=dict(raw_plan) if isinstance(raw_plan, Mapping) else None,
            plan_hash=data.get("plan_hash"),
            plan_summary=data.get("plan_summary"),
            policy_fields=dict(raw_policy_fields) if isinstance(raw_policy_fields, Mapping) else None,
            approval=dict(raw_approval) if isinstance(raw_approval, Mapping) else None,
            effects=[
                dict(e) if isinstance(e, Mapping) else {"value": e}
                for e in (data.get("effects") or [])
            ],
            outbox=[
                dict(o) if isinstance(o, Mapping) else {"value": o}
                for o in (data.get("outbox") or [])
            ],
            output=dict(raw_output) if isinstance(raw_output, Mapping) else None,
            error_code=data.get("error_code"),
            error_message=data.get("error_message"),
            authority=(
                ProcedureInvocationAuthority.from_dict(raw_authority)
                if isinstance(raw_authority, Mapping)
                else None
            ),
            receipt_id=data.get("receipt_id"),
            plan_duration_ms=_opt_int(data.get("plan_duration_ms")),
            execute_duration_ms=_opt_int(data.get("execute_duration_ms")),
            created_at=_as_int(data.get("created_at"), 0),
            updated_at=_as_int(data.get("updated_at"), 0),
            completed_at=_opt_int(data.get("completed_at")),
        )


@dataclass(slots=True)
class ProcedureRevisionResult:
    procedure: ProcedureRecord
    revision: ProcedureRevisionRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure": self.procedure.to_dict(),
            "revision": self.revision.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureRevisionResult:
        return cls(
            procedure=ProcedureRecord.from_dict(data.get("procedure") or {}),
            revision=ProcedureRevisionRecord.from_dict(data.get("revision") or {}),
        )


@dataclass(slots=True)
class ProcedureSimulationProgress:
    procedure_id: str
    slug: str
    revision: int
    stage: str
    message: str
    completed: int = 0
    total: int = 0
    started_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure_id": self.procedure_id,
            "slug": self.slug,
            "revision": self.revision,
            "stage": self.stage,
            "message": self.message,
            "completed": self.completed,
            "total": self.total,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureSimulationProgress:
        return cls(
            procedure_id=str(data.get("procedure_id") or ""),
            slug=str(data.get("slug") or ""),
            revision=int(data.get("revision") or 0),
            stage=str(data.get("stage") or ""),
            message=str(data.get("message") or ""),
            completed=int(data.get("completed") or 0),
            total=int(data.get("total") or 0),
            started_at=int(data.get("started_at") or 0),
            updated_at=int(data.get("updated_at") or 0),
        )


@dataclass(slots=True)
class GetProcedureResult:
    procedure: ProcedureRecord
    revisions: list[ProcedureRevisionRecord] = field(default_factory=list)
    active_simulation: ProcedureSimulationProgress | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "procedure": self.procedure.to_dict(),
            "revisions": [r.to_dict() for r in self.revisions],
        }
        if self.active_simulation is not None:
            out["active_simulation"] = self.active_simulation.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GetProcedureResult:
        raw_sim = data.get("active_simulation")
        return cls(
            procedure=ProcedureRecord.from_dict(data.get("procedure") or {}),
            revisions=[
                ProcedureRevisionRecord.from_dict(r)
                for r in (data.get("revisions") or [])
                if isinstance(r, Mapping)
            ],
            active_simulation=(
                ProcedureSimulationProgress.from_dict(raw_sim)
                if isinstance(raw_sim, Mapping)
                else None
            ),
        )


@dataclass(slots=True)
class SimulateProcedureResult:
    procedure: ProcedureRecord
    revision: ProcedureRevisionRecord
    simulation: ProcedureSimulationReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure": self.procedure.to_dict(),
            "revision": self.revision.to_dict(),
            "simulation": self.simulation.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimulateProcedureResult:
        return cls(
            procedure=ProcedureRecord.from_dict(data.get("procedure") or {}),
            revision=ProcedureRevisionRecord.from_dict(data.get("revision") or {}),
            simulation=ProcedureSimulationReport.from_dict(data.get("simulation") or {}),
        )


@dataclass(slots=True)
class SubmitProcedureResult:
    procedure: ProcedureRecord
    revision: ProcedureRevisionRecord
    review_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure": self.procedure.to_dict(),
            "revision": self.revision.to_dict(),
            "review_url": self.review_url,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SubmitProcedureResult:
        return cls(
            procedure=ProcedureRecord.from_dict(data.get("procedure") or {}),
            revision=ProcedureRevisionRecord.from_dict(data.get("revision") or {}),
            review_url=str(data.get("review_url") or ""),
        )


@dataclass(slots=True)
class SaveProcedureTestCaseResult:
    procedure: ProcedureRecord
    test_case: ProcedurePinnedTest

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure": self.procedure.to_dict(),
            "test_case": self.test_case.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SaveProcedureTestCaseResult:
        return cls(
            procedure=ProcedureRecord.from_dict(data.get("procedure") or {}),
            test_case=ProcedurePinnedTest.from_dict(data.get("test_case") or {}),
        )


@dataclass(slots=True)
class AuthorityFieldBinding:
    source: str
    fact: str | None = None
    plan_pointer: str | None = None
    literal: Any = None
    value_type: str | None = None
    lte_fact: str | None = None
    eq_fact: str | None = None
    one_of: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"source": self.source}
        if self.fact is not None:
            out["fact"] = self.fact
        if self.plan_pointer is not None:
            out["plan_pointer"] = self.plan_pointer
        if self.literal is not None:
            out["literal"] = self.literal
        if self.value_type is not None:
            out["value_type"] = self.value_type
        if self.lte_fact is not None:
            out["lte_fact"] = self.lte_fact
        if self.eq_fact is not None:
            out["eq_fact"] = self.eq_fact
        if self.one_of:
            out["one_of"] = list(self.one_of)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityFieldBinding:
        return cls(
            source=str(data.get("source") or ""),
            fact=data.get("fact"),
            plan_pointer=data.get("plan_pointer"),
            literal=data.get("literal"),
            value_type=data.get("value_type"),
            lte_fact=data.get("lte_fact"),
            eq_fact=data.get("eq_fact"),
            one_of=[str(v) for v in (data.get("one_of") or [])],
        )


@dataclass(slots=True)
class AuthorityOperationSpec:
    connection: str
    method: str
    origin: str
    path_template: str
    encoding: str
    fields: dict[str, AuthorityFieldBinding] = field(default_factory=dict)
    static_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "connection": self.connection,
            "method": self.method,
            "origin": self.origin,
            "path_template": self.path_template,
            "encoding": self.encoding,
            "fields": {
                k: v.to_dict() if isinstance(v, AuthorityFieldBinding) else dict(v)
                for k, v in self.fields.items()
            },
        }
        if self.static_headers:
            out["static_headers"] = dict(self.static_headers)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityOperationSpec:
        raw_fields = data.get("fields")
        raw_headers = data.get("static_headers")
        return cls(
            connection=str(data.get("connection") or ""),
            method=str(data.get("method") or ""),
            origin=str(data.get("origin") or ""),
            path_template=str(data.get("path_template") or ""),
            encoding=str(data.get("encoding") or ""),
            fields=(
                {
                    str(k): AuthorityFieldBinding.from_dict(v)
                    for k, v in raw_fields.items()
                    if isinstance(v, Mapping)
                }
                if isinstance(raw_fields, Mapping)
                else {}
            ),
            static_headers=(
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, Mapping)
                else {}
            ),
        )


@dataclass(slots=True)
class ProcedureAuthorityConfig:
    require_grant: bool = False
    allowed_source_ids: list[str] = field(default_factory=list)
    waive_human_approval: bool = False
    operation: AuthorityOperationSpec | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "require_grant": bool(self.require_grant),
            "allowed_source_ids": list(self.allowed_source_ids),
            "waive_human_approval": bool(self.waive_human_approval),
        }
        if self.operation is not None:
            out["operation"] = (
                self.operation.to_dict()
                if isinstance(self.operation, AuthorityOperationSpec)
                else dict(self.operation)
            )
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureAuthorityConfig:
        raw_op = data.get("operation")
        return cls(
            require_grant=bool(data.get("require_grant", False)),
            allowed_source_ids=[str(s) for s in (data.get("allowed_source_ids") or [])],
            waive_human_approval=bool(data.get("waive_human_approval", False)),
            operation=(
                AuthorityOperationSpec.from_dict(raw_op)
                if isinstance(raw_op, Mapping)
                else None
            ),
        )


@dataclass(slots=True)
class CompiledAuthorityOperationPreview:
    connection: str
    method: str
    origin: str
    exact_path: str
    content_type: str
    body_preview: str
    operation_sha256: str
    body_preview_truncated: bool = False
    body_bytes_len: int | None = None
    static_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "connection": self.connection,
            "method": self.method,
            "origin": self.origin,
            "exact_path": self.exact_path,
            "content_type": self.content_type,
            "body_preview": self.body_preview,
            "body_preview_truncated": bool(self.body_preview_truncated),
            "operation_sha256": self.operation_sha256,
        }
        if self.body_bytes_len is not None:
            out["body_bytes_len"] = int(self.body_bytes_len)
        if self.static_headers:
            out["static_headers"] = dict(self.static_headers)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CompiledAuthorityOperationPreview:
        raw_headers = data.get("static_headers")
        return cls(
            connection=str(data.get("connection") or ""),
            method=str(data.get("method") or ""),
            origin=str(data.get("origin") or ""),
            exact_path=str(data.get("exact_path") or ""),
            content_type=str(data.get("content_type") or ""),
            body_preview=str(data.get("body_preview") or ""),
            operation_sha256=str(data.get("operation_sha256") or ""),
            body_preview_truncated=bool(data.get("body_preview_truncated", False)),
            body_bytes_len=_opt_int(data.get("body_bytes_len")),
            static_headers=(
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, Mapping)
                else {}
            ),
        )


@dataclass(slots=True)
class ProcedureInvocationAuthority:
    grant_id: str
    source_id: str
    source_slug: str = ""
    source_version: int = 1
    attempt_epoch: int = 0
    facts_commitment_sha256: str = ""
    operation_sha256: str | None = None
    operation_preview: CompiledAuthorityOperationPreview | None = None
    dispatch_status: str | None = None
    upstream_status: int | None = None
    request_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "grant_id": self.grant_id,
            "source_id": self.source_id,
            "source_slug": self.source_slug,
            "source_version": int(self.source_version),
            "attempt_epoch": int(self.attempt_epoch),
            "facts_commitment_sha256": self.facts_commitment_sha256,
        }
        if self.operation_sha256 is not None:
            out["operation_sha256"] = self.operation_sha256
        if self.operation_preview is not None:
            out["operation_preview"] = self.operation_preview.to_dict()
        if self.dispatch_status is not None:
            out["dispatch_status"] = self.dispatch_status
        if self.upstream_status is not None:
            out["upstream_status"] = int(self.upstream_status)
        if self.request_sha256 is not None:
            out["request_sha256"] = self.request_sha256
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProcedureInvocationAuthority:
        raw_preview = data.get("operation_preview")
        return cls(
            grant_id=str(data.get("grant_id") or ""),
            source_id=str(data.get("source_id") or ""),
            source_slug=str(data.get("source_slug") or ""),
            source_version=_as_int(data.get("source_version"), 1),
            attempt_epoch=_as_int(data.get("attempt_epoch"), 0),
            facts_commitment_sha256=str(data.get("facts_commitment_sha256") or ""),
            operation_sha256=data.get("operation_sha256"),
            operation_preview=(
                CompiledAuthorityOperationPreview.from_dict(raw_preview)
                if isinstance(raw_preview, Mapping)
                else None
            ),
            dispatch_status=data.get("dispatch_status"),
            upstream_status=_opt_int(data.get("upstream_status")),
            request_sha256=data.get("request_sha256"),
        )


@dataclass(slots=True)
class AuthorityPinnedProcedure:
    procedure_id: str
    manifest_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"procedure_id": self.procedure_id}
        if self.manifest_sha256 is not None:
            out["manifest_sha256"] = self.manifest_sha256
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityPinnedProcedure:
        return cls(
            procedure_id=str(data.get("procedure_id") or ""),
            manifest_sha256=data.get("manifest_sha256"),
        )


@dataclass(slots=True)
class AuthorityFactExtractor:
    name: str
    pointer: str
    value_type: str
    required: bool = True
    string_format: str | None = None
    allowed_values: list[str] = field(default_factory=list)
    max_len: int | None = None
    min_int: int | None = None
    max_int: int | None = None
    agent_visible: bool = False
    guest_visible: bool = True

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "pointer": self.pointer,
            "value_type": self.value_type,
            "required": bool(self.required),
            "agent_visible": bool(self.agent_visible),
            "guest_visible": bool(self.guest_visible),
        }
        if self.string_format is not None:
            out["string_format"] = self.string_format
        if self.allowed_values:
            out["allowed_values"] = list(self.allowed_values)
        if self.max_len is not None:
            out["max_len"] = int(self.max_len)
        if self.min_int is not None:
            out["min_int"] = int(self.min_int)
        if self.max_int is not None:
            out["max_int"] = int(self.max_int)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityFactExtractor:
        return cls(
            name=str(data.get("name") or ""),
            pointer=str(data.get("pointer") or ""),
            value_type=str(data.get("value_type") or ""),
            required=bool(data.get("required", True)),
            string_format=data.get("string_format"),
            allowed_values=[str(v) for v in (data.get("allowed_values") or [])],
            max_len=_opt_int(data.get("max_len")),
            min_int=_opt_int(data.get("min_int")),
            max_int=_opt_int(data.get("max_int")),
            agent_visible=bool(data.get("agent_visible", False)),
            guest_visible=bool(data.get("guest_visible", True)),
        )


@dataclass(slots=True)
class AuthoritySourceView:
    id: str
    org_id: str
    slug: str
    name: str
    description: str = ""
    status: str = "active"
    version: int = 1
    ingest_mode: str = "standard_webhooks"
    ingest_url: str | None = None
    authority_namespace: str = ""
    allowed_procedures: list[AuthorityPinnedProcedure] = field(default_factory=list)
    event_type_field: str | None = None
    allowed_event_types: list[str] = field(default_factory=list)
    event_id_pointer: str = ""
    business_operation_id_pointer: str = ""
    facts_schema: list[AuthorityFactExtractor] = field(default_factory=list)
    default_ttl_secs: int = 3600
    max_mints_per_hour: int = 500
    max_active_grants: int = 1000
    has_signing_secret: bool = False
    previous_secret_expires_at: int | None = None
    signing_secret: str | None = None
    created_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "org_id": self.org_id,
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "status": self.status,
            "version": int(self.version),
            "ingest_mode": self.ingest_mode,
            "ingest_url": self.ingest_url,
            "authority_namespace": self.authority_namespace,
            "allowed_procedures": [p.to_dict() for p in self.allowed_procedures],
            "event_type_field": self.event_type_field,
            "allowed_event_types": list(self.allowed_event_types),
            "event_id_pointer": self.event_id_pointer,
            "business_operation_id_pointer": self.business_operation_id_pointer,
            "facts_schema": [f.to_dict() for f in self.facts_schema],
            "default_ttl_secs": int(self.default_ttl_secs),
            "max_mints_per_hour": int(self.max_mints_per_hour),
            "max_active_grants": int(self.max_active_grants),
            "has_signing_secret": bool(self.has_signing_secret),
            "previous_secret_expires_at": self.previous_secret_expires_at,
            "created_at": int(self.created_at),
            "updated_at": int(self.updated_at),
        }
        if self.signing_secret is not None:
            out["signing_secret"] = self.signing_secret
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthoritySourceView:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            slug=str(data.get("slug") or ""),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            status=str(data.get("status") or "active"),
            version=_as_int(data.get("version"), 1),
            ingest_mode=str(data.get("ingest_mode") or ""),
            ingest_url=data.get("ingest_url"),
            authority_namespace=str(data.get("authority_namespace") or ""),
            allowed_procedures=[
                AuthorityPinnedProcedure.from_dict(p)
                for p in (data.get("allowed_procedures") or [])
                if isinstance(p, Mapping)
            ],
            event_type_field=data.get("event_type_field"),
            allowed_event_types=[str(t) for t in (data.get("allowed_event_types") or [])],
            event_id_pointer=str(data.get("event_id_pointer") or ""),
            business_operation_id_pointer=str(data.get("business_operation_id_pointer") or ""),
            facts_schema=[
                AuthorityFactExtractor.from_dict(f)
                for f in (data.get("facts_schema") or [])
                if isinstance(f, Mapping)
            ],
            default_ttl_secs=_as_int(data.get("default_ttl_secs"), 3600),
            max_mints_per_hour=_as_int(data.get("max_mints_per_hour"), 500),
            max_active_grants=_as_int(data.get("max_active_grants"), 1000),
            has_signing_secret=bool(data.get("has_signing_secret", False)),
            previous_secret_expires_at=_opt_int(data.get("previous_secret_expires_at")),
            signing_secret=data.get("signing_secret"),
            created_at=_as_int(data.get("created_at"), 0),
            updated_at=_as_int(data.get("updated_at"), 0),
        )


@dataclass(slots=True)
class AuthorityDeliveryRecord:
    id: str
    org_id: str
    source_id: str
    status: str
    reason: str = ""
    event_type: str | None = None
    grant_id: str | None = None
    created_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "org_id": self.org_id,
            "source_id": self.source_id,
            "status": self.status,
            "reason": self.reason,
            "event_type": self.event_type,
            "grant_id": self.grant_id,
            "created_at": int(self.created_at),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityDeliveryRecord:
        return cls(
            id=str(data.get("id") or ""),
            org_id=str(data.get("org_id") or ""),
            source_id=str(data.get("source_id") or ""),
            status=str(data.get("status") or ""),
            reason=str(data.get("reason") or ""),
            event_type=data.get("event_type"),
            grant_id=data.get("grant_id"),
            created_at=_as_int(data.get("created_at"), 0),
        )


@dataclass(slots=True)
class GetAuthoritySourceResult:
    source: AuthoritySourceView
    recent_deliveries: list[AuthorityDeliveryRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.to_dict(),
            "recent_deliveries": [d.to_dict() for d in self.recent_deliveries],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GetAuthoritySourceResult:
        return cls(
            source=AuthoritySourceView.from_dict(data.get("source") or {}),
            recent_deliveries=[
                AuthorityDeliveryRecord.from_dict(d)
                for d in (data.get("recent_deliveries") or [])
                if isinstance(d, Mapping)
            ],
        )


@dataclass(slots=True)
class TestAuthorityExtractResult:
    valid: bool
    event_type: str | None = None
    external_event_id: str | None = None
    business_operation_id: str | None = None
    facts: dict[str, Any] | None = None
    agent_visible_facts: dict[str, Any] | None = None
    guest_visible_facts: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"valid": bool(self.valid)}
        if self.event_type is not None:
            out["event_type"] = self.event_type
        if self.external_event_id is not None:
            out["external_event_id"] = self.external_event_id
        if self.business_operation_id is not None:
            out["business_operation_id"] = self.business_operation_id
        if self.facts is not None:
            out["facts"] = dict(self.facts)
        if self.agent_visible_facts is not None:
            out["agent_visible_facts"] = dict(self.agent_visible_facts)
        if self.guest_visible_facts is not None:
            out["guest_visible_facts"] = dict(self.guest_visible_facts)
        if self.error_code is not None:
            out["error_code"] = self.error_code
        if self.error_message is not None:
            out["error_message"] = self.error_message
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TestAuthorityExtractResult:
        raw_facts = data.get("facts")
        raw_agent = data.get("agent_visible_facts")
        raw_guest = data.get("guest_visible_facts")
        return cls(
            valid=bool(data.get("valid", False)),
            event_type=data.get("event_type"),
            external_event_id=data.get("external_event_id"),
            business_operation_id=data.get("business_operation_id"),
            facts=dict(raw_facts) if isinstance(raw_facts, Mapping) else None,
            agent_visible_facts=dict(raw_agent) if isinstance(raw_agent, Mapping) else None,
            guest_visible_facts=dict(raw_guest) if isinstance(raw_guest, Mapping) else None,
            error_code=data.get("error_code"),
            error_message=data.get("error_message"),
        )


@dataclass(slots=True)
class AuthorityGrantView:
    id: str
    source_id: str
    source_slug: str = ""
    event_type: str = ""
    allowed_procedures: list[AuthorityPinnedProcedure] = field(default_factory=list)
    status: str = ""
    expires_at: int = 0
    created_at: int = 0
    org_id: str | None = None
    source_version: int | None = None
    authority_namespace: str | None = None
    external_event_id: str | None = None
    business_operation_id: str | None = None
    event_payload_sha256: str | None = None
    facts: dict[str, Any] | None = None
    visible_facts: dict[str, Any] | None = None
    facts_commitment_sha256: str | None = None
    attempt_epoch: int | None = None
    reserved_by_invocation_id: str | None = None
    reservation_expires_at: int | None = None
    consumed_by_invocation_id: str | None = None
    operation_sha256: str | None = None
    dispatch_started_at: int | None = None
    dispatch_upstream_status: int | None = None
    dispatch_request_sha256: str | None = None
    consumed_at: int | None = None
    revoked_at: int | None = None
    revoked_by: str | None = None
    reconciled_at: int | None = None
    reconciled_by: str | None = None
    reconcile_note: str | None = None
    updated_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "source_id": self.source_id,
            "source_slug": self.source_slug,
            "event_type": self.event_type,
            "allowed_procedures": [p.to_dict() for p in self.allowed_procedures],
            "status": self.status,
            "expires_at": int(self.expires_at),
            "created_at": int(self.created_at),
        }
        if self.org_id is not None:
            out["org_id"] = self.org_id
        if self.source_version is not None:
            out["source_version"] = int(self.source_version)
        if self.authority_namespace is not None:
            out["authority_namespace"] = self.authority_namespace
        if self.external_event_id is not None:
            out["external_event_id"] = self.external_event_id
        if self.business_operation_id is not None:
            out["business_operation_id"] = self.business_operation_id
        if self.event_payload_sha256 is not None:
            out["event_payload_sha256"] = self.event_payload_sha256
        if self.facts is not None:
            out["facts"] = dict(self.facts)
        if self.visible_facts is not None:
            out["visible_facts"] = dict(self.visible_facts)
        if self.facts_commitment_sha256 is not None:
            out["facts_commitment_sha256"] = self.facts_commitment_sha256
        if self.attempt_epoch is not None:
            out["attempt_epoch"] = int(self.attempt_epoch)
        if self.reserved_by_invocation_id is not None:
            out["reserved_by_invocation_id"] = self.reserved_by_invocation_id
        if self.reservation_expires_at is not None:
            out["reservation_expires_at"] = int(self.reservation_expires_at)
        if self.consumed_by_invocation_id is not None:
            out["consumed_by_invocation_id"] = self.consumed_by_invocation_id
        if self.operation_sha256 is not None:
            out["operation_sha256"] = self.operation_sha256
        if self.dispatch_started_at is not None:
            out["dispatch_started_at"] = int(self.dispatch_started_at)
        if self.dispatch_upstream_status is not None:
            out["dispatch_upstream_status"] = int(self.dispatch_upstream_status)
        if self.dispatch_request_sha256 is not None:
            out["dispatch_request_sha256"] = self.dispatch_request_sha256
        if self.consumed_at is not None:
            out["consumed_at"] = int(self.consumed_at)
        if self.revoked_at is not None:
            out["revoked_at"] = int(self.revoked_at)
        if self.revoked_by is not None:
            out["revoked_by"] = self.revoked_by
        if self.reconciled_at is not None:
            out["reconciled_at"] = int(self.reconciled_at)
        if self.reconciled_by is not None:
            out["reconciled_by"] = self.reconciled_by
        if self.reconcile_note is not None:
            out["reconcile_note"] = self.reconcile_note
        if self.updated_at is not None:
            out["updated_at"] = int(self.updated_at)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityGrantView:
        raw_facts = data.get("facts")
        raw_visible = data.get("visible_facts")
        return cls(
            id=str(data.get("id") or ""),
            source_id=str(data.get("source_id") or ""),
            source_slug=str(data.get("source_slug") or ""),
            event_type=str(data.get("event_type") or ""),
            allowed_procedures=[
                AuthorityPinnedProcedure.from_dict(p)
                for p in (data.get("allowed_procedures") or [])
                if isinstance(p, Mapping)
            ],
            status=str(data.get("status") or ""),
            expires_at=_as_int(data.get("expires_at"), 0),
            created_at=_as_int(data.get("created_at"), 0),
            org_id=data.get("org_id"),
            source_version=_opt_int(data.get("source_version")),
            authority_namespace=data.get("authority_namespace"),
            external_event_id=data.get("external_event_id"),
            business_operation_id=data.get("business_operation_id"),
            event_payload_sha256=data.get("event_payload_sha256"),
            facts=dict(raw_facts) if isinstance(raw_facts, Mapping) else None,
            visible_facts=dict(raw_visible) if isinstance(raw_visible, Mapping) else None,
            facts_commitment_sha256=data.get("facts_commitment_sha256"),
            attempt_epoch=_opt_int(data.get("attempt_epoch")),
            reserved_by_invocation_id=data.get("reserved_by_invocation_id"),
            reservation_expires_at=_opt_int(data.get("reservation_expires_at")),
            consumed_by_invocation_id=data.get("consumed_by_invocation_id"),
            operation_sha256=data.get("operation_sha256"),
            dispatch_started_at=_opt_int(data.get("dispatch_started_at")),
            dispatch_upstream_status=_opt_int(data.get("dispatch_upstream_status")),
            dispatch_request_sha256=data.get("dispatch_request_sha256"),
            consumed_at=_opt_int(data.get("consumed_at")),
            revoked_at=_opt_int(data.get("revoked_at")),
            revoked_by=data.get("revoked_by"),
            reconciled_at=_opt_int(data.get("reconciled_at")),
            reconciled_by=data.get("reconciled_by"),
            reconcile_note=data.get("reconcile_note"),
            updated_at=_opt_int(data.get("updated_at")),
        )


@dataclass(slots=True)
class AuthorityTransitionRecord:
    id: str
    grant_id: str
    org_id: str
    from_status: str
    to_status: str
    attempt_epoch: int = 0
    invocation_id: str | None = None
    actor: str = ""
    reason: str = ""
    created_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "grant_id": self.grant_id,
            "org_id": self.org_id,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "attempt_epoch": int(self.attempt_epoch),
            "invocation_id": self.invocation_id,
            "actor": self.actor,
            "reason": self.reason,
            "created_at": int(self.created_at),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthorityTransitionRecord:
        return cls(
            id=str(data.get("id") or ""),
            grant_id=str(data.get("grant_id") or ""),
            org_id=str(data.get("org_id") or ""),
            from_status=str(data.get("from_status") or ""),
            to_status=str(data.get("to_status") or ""),
            attempt_epoch=_as_int(data.get("attempt_epoch"), 0),
            invocation_id=data.get("invocation_id"),
            actor=str(data.get("actor") or ""),
            reason=str(data.get("reason") or ""),
            created_at=_as_int(data.get("created_at"), 0),
        )


@dataclass(slots=True)
class MintAuthorityEventResult:
    accepted: bool
    deduplicated: bool = False
    reason: str | None = None
    grant: AuthorityGrantView | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "accepted": bool(self.accepted),
            "deduplicated": bool(self.deduplicated),
        }
        if self.reason is not None:
            out["reason"] = self.reason
        if self.grant is not None:
            out["grant"] = self.grant.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MintAuthorityEventResult:
        raw_grant = data.get("grant")
        return cls(
            accepted=bool(data.get("accepted", False)),
            deduplicated=bool(data.get("deduplicated", False)),
            reason=data.get("reason"),
            grant=(
                AuthorityGrantView.from_dict(raw_grant)
                if isinstance(raw_grant, Mapping)
                else None
            ),
        )


@dataclass(slots=True)
class GetAuthorityGrantResult:
    grant: AuthorityGrantView
    transitions: list[AuthorityTransitionRecord] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"grant": self.grant.to_dict()}
        if self.transitions is not None:
            out["transitions"] = [t.to_dict() for t in self.transitions]
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GetAuthorityGrantResult:
        raw_transitions = data.get("transitions")
        return cls(
            grant=AuthorityGrantView.from_dict(data.get("grant") or {}),
            transitions=(
                [
                    AuthorityTransitionRecord.from_dict(t)
                    for t in raw_transitions
                    if isinstance(t, Mapping)
                ]
                if isinstance(raw_transitions, list)
                else None
            ),
        )


@dataclass(slots=True)
class RevokeAuthorityGrantResult:
    grant: AuthorityGrantView
    cancelled_invocation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant": self.grant.to_dict(),
            "cancelled_invocation_id": self.cancelled_invocation_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RevokeAuthorityGrantResult:
        return cls(
            grant=AuthorityGrantView.from_dict(data.get("grant") or {}),
            cancelled_invocation_id=data.get("cancelled_invocation_id"),
        )


@dataclass(slots=True)
class ReconcileAuthorityGrantResult:
    grant: AuthorityGrantView

    def to_dict(self) -> dict[str, Any]:
        return {"grant": self.grant.to_dict()}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReconcileAuthorityGrantResult:
        return cls(
            grant=AuthorityGrantView.from_dict(data.get("grant") or {}),
        )


@dataclass(slots=True)
class TestUpstreamProxyResult:
    ok: bool
    scheme: str
    host: str
    port: int
    resolved_ip: str
    latency_ms: int
    tls_verified: bool = False
    auth_tested: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "resolved_ip": self.resolved_ip,
            "latency_ms": self.latency_ms,
            "tls_verified": self.tls_verified,
            "auth_tested": self.auth_tested,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TestUpstreamProxyResult:
        return cls(
            ok=bool(data.get("ok", False)),
            scheme=str(data.get("scheme", "")),
            host=str(data.get("host", "")),
            port=int(data.get("port", 0)),
            resolved_ip=str(data.get("resolved_ip", "")),
            latency_ms=int(data.get("latency_ms", 0)),
            tls_verified=bool(data.get("tls_verified", False)),
            auth_tested=bool(data.get("auth_tested", False)),
        )


@dataclass(slots=True)
class MintSandboxOidcTokenResult:
    token: str
    issuer: str
    subject: str
    audience: str
    kid: str
    alg: str
    execution_id: str
    expires_at_unix: int
    jwks_uri: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "issuer": self.issuer,
            "subject": self.subject,
            "audience": self.audience,
            "kid": self.kid,
            "alg": self.alg,
            "execution_id": self.execution_id,
            "expires_at_unix": self.expires_at_unix,
            "jwks_uri": self.jwks_uri,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MintSandboxOidcTokenResult:
        return cls(
            token=str(data.get("token", "")),
            issuer=str(data.get("issuer", "")),
            subject=str(data.get("subject", "")),
            audience=str(data.get("audience", "")),
            kid=str(data.get("kid", "")),
            alg=str(data.get("alg", "")),
            execution_id=str(data.get("execution_id", "")),
            expires_at_unix=int(data.get("expires_at_unix", 0)),
            jwks_uri=str(data.get("jwks_uri", "")),
        )


@dataclass(slots=True)
class OidcPublicJwk:
    kty: str
    kid: str
    use: str | None = None
    alg: str | None = None
    crv: str | None = None
    x: str | None = None
    y: str | None = None
    n: str | None = None
    e: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kty": self.kty, "kid": self.kid}
        for key in ("use", "alg", "crv", "x", "y", "n", "e"):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OidcPublicJwk:
        return cls(
            kty=str(data.get("kty", "")),
            kid=str(data.get("kid", "")),
            use=data.get("use"),
            alg=data.get("alg"),
            crv=data.get("crv"),
            x=data.get("x"),
            y=data.get("y"),
            n=data.get("n"),
            e=data.get("e"),
        )


@dataclass(slots=True)
class OidcJwksResult:
    keys: list[OidcPublicJwk] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"keys": [k.to_dict() for k in self.keys]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OidcJwksResult:
        return cls(
            keys=[
                OidcPublicJwk.from_dict(k)
                for k in (data.get("keys") or [])
                if isinstance(k, Mapping)
            ]
        )


@dataclass(slots=True)
class OidcTrustBinding:
    id: str
    org_id: str
    name: str
    issuer: str
    audience: str
    granted_scopes: list[str]
    max_ttl_secs: int
    enabled: bool = True
    created_at_unix: int = 0
    jwks_uri: str | None = None
    subject_pattern: str | None = None
    claim_match: dict[str, str] = field(default_factory=dict)
    last_used_at_unix: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "org_id": self.org_id,
            "name": self.name,
            "issuer": self.issuer,
            "audience": self.audience,
            "claim_match": dict(self.claim_match),
            "granted_scopes": list(self.granted_scopes),
            "max_ttl_secs": self.max_ttl_secs,
            "enabled": self.enabled,
            "created_at_unix": self.created_at_unix,
        }
        if self.jwks_uri is not None:
            out["jwks_uri"] = self.jwks_uri
        if self.subject_pattern is not None:
            out["subject_pattern"] = self.subject_pattern
        if self.last_used_at_unix is not None:
            out["last_used_at_unix"] = self.last_used_at_unix
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OidcTrustBinding:
        raw_claims = data.get("claim_match")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            issuer=str(data.get("issuer", "")),
            audience=str(data.get("audience", "")),
            jwks_uri=data.get("jwks_uri"),
            subject_pattern=data.get("subject_pattern"),
            claim_match=(
                {str(k): str(v) for k, v in raw_claims.items()}
                if isinstance(raw_claims, Mapping)
                else {}
            ),
            granted_scopes=[str(s) for s in (data.get("granted_scopes") or [])],
            max_ttl_secs=int(data.get("max_ttl_secs", 0)),
            enabled=bool(data.get("enabled", True)),
            created_at_unix=int(data.get("created_at_unix", 0)),
            last_used_at_unix=(
                int(data["last_used_at_unix"])
                if data.get("last_used_at_unix") is not None
                else None
            ),
        )


@dataclass(slots=True)
class OidcTokenExchangeResult:
    access_token: str
    token_type: str
    expires_in: int
    expires_at_unix: int
    org_id: str
    binding_id: str
    binding_name: str
    issuer: str
    subject: str
    scopes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "expires_at_unix": self.expires_at_unix,
            "org_id": self.org_id,
            "binding_id": self.binding_id,
            "binding_name": self.binding_name,
            "issuer": self.issuer,
            "subject": self.subject,
            "scopes": list(self.scopes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OidcTokenExchangeResult:
        return cls(
            access_token=str(data.get("access_token", "")),
            token_type=str(data.get("token_type", "Bearer")),
            expires_in=int(data.get("expires_in", 0)),
            expires_at_unix=int(data.get("expires_at_unix", 0)),
            org_id=str(data.get("org_id", "")),
            binding_id=str(data.get("binding_id", "")),
            binding_name=str(data.get("binding_name", "")),
            issuer=str(data.get("issuer", "")),
            subject=str(data.get("subject", "")),
            scopes=[str(s) for s in (data.get("scopes") or [])],
        )


@dataclass
class CredentialPackDiscoveryItem:
    id: str
    name: str
    modes: list[str]
    default_mode: str
    supports_scope: bool
    domains: list[str]
    env_vars: list[str]
    ready: bool
    source: str
    examples: list[str]
    scope_hint: str | None = None
    source_detail: str | None = None
    missing_setup_hint: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CredentialPackDiscoveryItem:
        return cls(
            id=str(data.get("id", "")),
            name=str(data.get("name", "")),
            modes=[str(m) for m in (data.get("modes") or [])],
            default_mode=str(data.get("default_mode", "ro")),
            supports_scope=bool(data.get("supports_scope", False)),
            domains=[str(d) for d in (data.get("domains") or [])],
            env_vars=[str(e) for e in (data.get("env_vars") or [])],
            ready=bool(data.get("ready", False)),
            source=str(data.get("source", "unconfigured")),
            examples=[str(x) for x in (data.get("examples") or [])],
            scope_hint=str(data["scope_hint"]) if data.get("scope_hint") is not None else None,
            source_detail=str(data["source_detail"]) if data.get("source_detail") is not None else None,
            missing_setup_hint=(
                str(data["missing_setup_hint"]) if data.get("missing_setup_hint") is not None else None
            ),
        )


@dataclass
class CredentialPacksDiscoveryResponse:
    packs: list[CredentialPackDiscoveryItem]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CredentialPacksDiscoveryResponse:
        raw_packs = data.get("packs") if isinstance(data, Mapping) else []
        return cls(
            packs=[CredentialPackDiscoveryItem.from_dict(p) for p in (raw_packs or [])],
        )


@dataclass(slots=True)
class AlarmTarget:
    type: str
    sandbox_id: str | None = None
    match_labels: dict[str, str] | None = None
    exclude_ephemeral: bool | None = None

    @classmethod
    def sandbox(cls, sandbox_id: str) -> AlarmTarget:
        return cls(type="sandbox", sandbox_id=sandbox_id)

    @classmethod
    def labels(cls, match_labels: Mapping[str, str]) -> AlarmTarget:
        return cls(type="labels", match_labels={str(k): str(v) for k, v in match_labels.items()})

    @classmethod
    def org(cls, *, exclude_ephemeral: bool = True) -> AlarmTarget:
        return cls(type="org", exclude_ephemeral=bool(exclude_ephemeral))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.type == "sandbox" and self.sandbox_id is not None:
            out["sandbox_id"] = self.sandbox_id
        elif self.type == "labels" and self.match_labels is not None:
            out["match_labels"] = dict(self.match_labels)
        elif self.type == "org" and self.exclude_ephemeral is not None:
            out["exclude_ephemeral"] = bool(self.exclude_ephemeral)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmTarget:
        raw_labels = data.get("match_labels")
        return cls(
            type=str(data.get("type", "")),
            sandbox_id=str(data["sandbox_id"]) if data.get("sandbox_id") is not None else None,
            match_labels=(
                {str(k): str(v) for k, v in raw_labels.items()}
                if isinstance(raw_labels, Mapping)
                else None
            ),
            exclude_ephemeral=(
                bool(data["exclude_ephemeral"])
                if data.get("exclude_ephemeral") is not None
                else None
            ),
        )


@dataclass(slots=True)
class AlarmCondition:
    type: str
    window_secs: int | None = None
    domains: list[str] | None = None
    path_prefix: str | None = None
    require_success: bool | None = None
    min_requests: int | None = None
    error_rate_pct: int | None = None

    @classmethod
    def egress_inactivity(
        cls,
        *,
        window_secs: int | None = None,
        domains: Sequence[str] | None = None,
        path_prefix: str | None = None,
        require_success: bool | None = None,
    ) -> AlarmCondition:
        return cls(
            type="egress_inactivity",
            window_secs=window_secs,
            domains=list(domains) if domains is not None else None,
            path_prefix=path_prefix,
            require_success=require_success,
        )

    @classmethod
    def egress_error_spike(
        cls,
        *,
        window_secs: int | None = None,
        min_requests: int | None = None,
        error_rate_pct: int | None = None,
        domains: Sequence[str] | None = None,
        path_prefix: str | None = None,
    ) -> AlarmCondition:
        return cls(
            type="egress_error_spike",
            window_secs=window_secs,
            min_requests=min_requests,
            error_rate_pct=error_rate_pct,
            domains=list(domains) if domains is not None else None,
            path_prefix=path_prefix,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.window_secs is not None:
            out["window_secs"] = int(self.window_secs)
        if self.domains is not None:
            out["domains"] = list(self.domains)
        if self.path_prefix is not None:
            out["path_prefix"] = self.path_prefix
        if self.type == "egress_inactivity" and self.require_success is not None:
            out["require_success"] = bool(self.require_success)
        if self.type == "egress_error_spike":
            if self.min_requests is not None:
                out["min_requests"] = int(self.min_requests)
            if self.error_rate_pct is not None:
                out["error_rate_pct"] = int(self.error_rate_pct)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmCondition:
        raw_domains = data.get("domains")
        return cls(
            type=str(data.get("type", "")),
            window_secs=int(data["window_secs"]) if data.get("window_secs") is not None else None,
            domains=[str(d) for d in raw_domains] if isinstance(raw_domains, list) else None,
            path_prefix=str(data["path_prefix"]) if data.get("path_prefix") is not None else None,
            require_success=(
                bool(data["require_success"]) if data.get("require_success") is not None else None
            ),
            min_requests=(
                int(data["min_requests"]) if data.get("min_requests") is not None else None
            ),
            error_rate_pct=(
                int(data["error_rate_pct"]) if data.get("error_rate_pct") is not None else None
            ),
        )


@dataclass(slots=True)
class AlarmEmailConfig:
    enabled: bool | None = None
    recipient_mode: str | None = None
    member_user_ids: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.enabled is not None:
            out["enabled"] = bool(self.enabled)
        if self.recipient_mode is not None:
            out["recipient_mode"] = self.recipient_mode
        if self.member_user_ids is not None:
            out["member_user_ids"] = list(self.member_user_ids)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmEmailConfig:
        raw_ids = data.get("member_user_ids")
        return cls(
            enabled=bool(data["enabled"]) if data.get("enabled") is not None else None,
            recipient_mode=(
                str(data["recipient_mode"]) if data.get("recipient_mode") is not None else None
            ),
            member_user_ids=[str(uid) for uid in raw_ids] if isinstance(raw_ids, list) else None,
        )


@dataclass(slots=True)
class AlarmChannels:
    email: AlarmEmailConfig | Mapping[str, Any] | None = None
    notify_webhooks: bool | None = None
    notify_slack: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.email is not None:
            out["email"] = (
                self.email.to_dict()
                if isinstance(self.email, AlarmEmailConfig)
                else dict(self.email)
            )
        if self.notify_webhooks is not None:
            out["notify_webhooks"] = bool(self.notify_webhooks)
        if self.notify_slack is not None:
            out["notify_slack"] = bool(self.notify_slack)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmChannels:
        raw_email = data.get("email")
        return cls(
            email=AlarmEmailConfig.from_dict(raw_email) if isinstance(raw_email, Mapping) else None,
            notify_webhooks=(
                bool(data["notify_webhooks"]) if data.get("notify_webhooks") is not None else None
            ),
            notify_slack=(
                bool(data["notify_slack"]) if data.get("notify_slack") is not None else None
            ),
        )


@dataclass(slots=True)
class AlarmWarning:
    code: str
    message: str
    sandbox_id: str | None = None
    domain: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmWarning:
        return cls(
            code=str(data.get("code", "")),
            message=str(data.get("message", "")),
            sandbox_id=str(data["sandbox_id"]) if data.get("sandbox_id") is not None else None,
            domain=str(data["domain"]) if data.get("domain") is not None else None,
        )


@dataclass(slots=True)
class AlarmInstance:
    alarm_id: str
    sandbox_id: str
    state: str
    baseline_unix: int
    last_evaluated_unix: int
    last_window_requests: int
    last_window_errors: int
    updated_at_unix: int
    sandbox_name: str | None = None
    sandbox_state: str | None = None
    last_matching_activity_unix: int | None = None
    last_error_unix: int | None = None
    firing_since_unix: int | None = None
    last_notified_unix: int | None = None
    not_running_since_unix: int | None = None
    last_reason: str | None = None
    last_error_rate_pct: float | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmInstance:
        return cls(
            alarm_id=str(data.get("alarm_id", "")),
            sandbox_id=str(data.get("sandbox_id", "")),
            sandbox_name=(
                str(data["sandbox_name"]) if data.get("sandbox_name") is not None else None
            ),
            sandbox_state=(
                str(data["sandbox_state"]) if data.get("sandbox_state") is not None else None
            ),
            state=str(data.get("state", "pending_grace")),
            baseline_unix=int(data.get("baseline_unix", 0)),
            last_matching_activity_unix=(
                int(data["last_matching_activity_unix"])
                if data.get("last_matching_activity_unix") is not None
                else None
            ),
            last_error_unix=(
                int(data["last_error_unix"]) if data.get("last_error_unix") is not None else None
            ),
            firing_since_unix=(
                int(data["firing_since_unix"])
                if data.get("firing_since_unix") is not None
                else None
            ),
            last_notified_unix=(
                int(data["last_notified_unix"])
                if data.get("last_notified_unix") is not None
                else None
            ),
            not_running_since_unix=(
                int(data["not_running_since_unix"])
                if data.get("not_running_since_unix") is not None
                else None
            ),
            last_reason=str(data["last_reason"]) if data.get("last_reason") is not None else None,
            last_evaluated_unix=int(data.get("last_evaluated_unix", 0)),
            last_error_rate_pct=(
                float(data["last_error_rate_pct"])
                if data.get("last_error_rate_pct") is not None
                else None
            ),
            last_window_requests=int(data.get("last_window_requests", 0)),
            last_window_errors=int(data.get("last_window_errors", 0)),
            updated_at_unix=int(data.get("updated_at_unix", 0)),
        )


@dataclass(slots=True)
class AlarmEvent:
    id: str
    alarm_id: str
    event_type: str
    reason: str
    summary: str
    channels_notified: list[str]
    created_at_unix: int
    sandbox_id: str | None = None
    sandbox_name: str | None = None
    outage_duration_secs: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmEvent:
        return cls(
            id=str(data.get("id", "")),
            alarm_id=str(data.get("alarm_id", "")),
            sandbox_id=str(data["sandbox_id"]) if data.get("sandbox_id") is not None else None,
            sandbox_name=(
                str(data["sandbox_name"]) if data.get("sandbox_name") is not None else None
            ),
            event_type=str(data.get("event_type", "")),
            reason=str(data.get("reason", "")),
            summary=str(data.get("summary", "")),
            outage_duration_secs=(
                int(data["outage_duration_secs"])
                if data.get("outage_duration_secs") is not None
                else None
            ),
            channels_notified=[str(c) for c in (data.get("channels_notified") or [])],
            created_at_unix=int(data.get("created_at_unix", 0)),
        )


@dataclass(slots=True)
class Alarm:
    id: str
    org_id: str
    name: str
    description: str
    enabled: bool
    status: str
    is_muted: bool
    target: AlarmTarget
    condition: AlarmCondition
    when_not_running: str
    not_running_grace_secs: int
    startup_grace_secs: int
    repeat_interval_secs: int
    notify_on_resolve: bool
    channels: AlarmChannels
    matched_sandboxes: int
    firing_sandboxes: int
    created_at_unix: int
    updated_at_unix: int
    enabled_at_unix: int
    muted_until_unix: int | None = None
    disabled_reason: str | None = None
    last_matching_activity_unix: int | None = None
    last_evaluated_unix: int | None = None
    instances: list[AlarmInstance] = field(default_factory=list)
    warnings: list[AlarmWarning] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Alarm:
        raw_target = data.get("target")
        raw_condition = data.get("condition")
        raw_channels = data.get("channels")
        return cls(
            id=str(data.get("id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            enabled=bool(data.get("enabled", True)),
            status=str(data.get("status", "ok")),
            is_muted=bool(data.get("is_muted", False)),
            muted_until_unix=(
                int(data["muted_until_unix"]) if data.get("muted_until_unix") is not None else None
            ),
            disabled_reason=(
                str(data["disabled_reason"]) if data.get("disabled_reason") is not None else None
            ),
            target=AlarmTarget.from_dict(raw_target if isinstance(raw_target, Mapping) else {}),
            condition=AlarmCondition.from_dict(
                raw_condition if isinstance(raw_condition, Mapping) else {}
            ),
            when_not_running=str(data.get("when_not_running", "pause")),
            not_running_grace_secs=int(data.get("not_running_grace_secs", 0)),
            startup_grace_secs=int(data.get("startup_grace_secs", 0)),
            repeat_interval_secs=int(data.get("repeat_interval_secs", 0)),
            notify_on_resolve=bool(data.get("notify_on_resolve", True)),
            channels=AlarmChannels.from_dict(
                raw_channels if isinstance(raw_channels, Mapping) else {}
            ),
            matched_sandboxes=int(data.get("matched_sandboxes", 0)),
            firing_sandboxes=int(data.get("firing_sandboxes", 0)),
            last_matching_activity_unix=(
                int(data["last_matching_activity_unix"])
                if data.get("last_matching_activity_unix") is not None
                else None
            ),
            last_evaluated_unix=(
                int(data["last_evaluated_unix"])
                if data.get("last_evaluated_unix") is not None
                else None
            ),
            instances=[
                AlarmInstance.from_dict(item)
                for item in (data.get("instances") or [])
                if isinstance(item, Mapping)
            ],
            warnings=[
                AlarmWarning.from_dict(item)
                for item in (data.get("warnings") or [])
                if isinstance(item, Mapping)
            ],
            created_at_unix=int(data.get("created_at_unix", 0)),
            updated_at_unix=int(data.get("updated_at_unix", 0)),
            enabled_at_unix=int(data.get("enabled_at_unix", 0)),
        )


@dataclass(slots=True)
class AlarmMutationResult:
    alarm: Alarm
    warnings: list[AlarmWarning] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmMutationResult:
        raw_alarm = data.get("alarm", data)
        return cls(
            alarm=Alarm.from_dict(raw_alarm if isinstance(raw_alarm, Mapping) else {}),
            warnings=[
                AlarmWarning.from_dict(item)
                for item in (data.get("warnings") or [])
                if isinstance(item, Mapping)
            ],
        )


@dataclass(slots=True)
class AlarmChannelTestResult:
    channel: str
    status: str
    recipients: int
    detail: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlarmChannelTestResult:
        return cls(
            channel=str(data.get("channel", "")),
            status=str(data.get("status", "")),
            recipients=int(data.get("recipients", 0)),
            detail=str(data["detail"]) if data.get("detail") is not None else None,
        )
