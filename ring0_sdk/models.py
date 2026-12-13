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
    hibernate_after_secs: int = 0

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
class NetworkPolicy:
    outbound: str = "open"
    inbound: str = "ring0-only"
    allow_domains: list[str] = field(default_factory=list)
    credentials: list[CredentialRule] = field(default_factory=list)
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
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NetworkPolicy:
        raw_dl = data.get("doom_loop_guard")
        raw_vcr = data.get("vcr")
        raw_dlp = data.get("dlp")
        return cls(
            outbound=str(data.get("outbound", "open")),
            inbound=str(data.get("inbound", "ring0-only")),
            allow_domains=list(data.get("allow_domains") or []),
            credentials=[CredentialRule.from_dict(c) for c in (data.get("credentials") or [])],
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
        )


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
    ttl_action: str = "stop"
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

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Sandbox:
        raw_pol = data.get("network_policy")
        pol = NetworkPolicy.from_dict(raw_pol) if isinstance(raw_pol, Mapping) else None
        raw_dl = data.get("doom_loop_status")
        dl_status = DoomLoopStatus.from_dict(raw_dl) if isinstance(raw_dl, Mapping) else None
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
        )


@dataclass(slots=True)
class ResolveApprovalResult:
    resolved: bool
    approval_id: str
    approved: bool
    woke_sandbox: bool = False
    wake_ms: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResolveApprovalResult:
        return cls(
            resolved=bool(data.get("resolved", False)),
            approval_id=str(data.get("approval_id", "")),
            approved=bool(data.get("approved", False)),
            woke_sandbox=bool(data.get("woke_sandbox", False)),
            wake_ms=int(data["wake_ms"]) if data.get("wake_ms") is not None else None,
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
    active: bool = True
    created_at: str = ""
    expires_at: str | None = None
    revoked_at: str | None = None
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
        return cls(
            id=str(data.get("id", "")),
            org_id=data.get("org_id"),
            name=str(data.get("name", "")),
            key_prefix=str(data.get("key_prefix", "")),
            key=data.get("key"),
            plan=data.get("plan"),
            scopes=list(data.get("scopes") or []),
            active=bool(data.get("active", True)),
            created_at=str(data.get("created_at") or ""),
            expires_at=data.get("expires_at"),
            revoked_at=data.get("revoked_at"),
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
        return cls(
            url=str(data.get("url", "")),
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

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalConfigRecord:
        raw_pol = data.get("network_policy")
        raw_cap = data.get("max_llm_spend_usd")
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
