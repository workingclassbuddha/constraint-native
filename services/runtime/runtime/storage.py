from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .schemas import PolicyBundle

from .schemas import (
    ActionKind,
    ActionProposal,
    AgentManifest,
    AgentSession,
    ApprovalRequest,
    ApprovalStatus,
    AgentStatus,
    CapabilityGrant,
    EvolutionProposal,
    ExecutionPath,
    GauntletRun,
    MemoryRecord,
    MCPServerManifest,
    MCPToolPolicy,
    PathEvent,
    PathEventType,
    PathIndexItem,
    PathSignatureStatus,
    PathSummary,
    PluginManifest,
    PluginRiskReport,
    PromotionResult,
    RunEvent,
    RunEventType,
    RunResponse,
)
from .signing import ed25519_public_key, sha256_json, sign_json, signature_algorithm, verification_key_fingerprint


SCHEMA_VERSION = 4


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _enum_value(value: Any) -> str:
    return getattr(value, "value", str(value))


class RunStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        configured = db_path or os.getenv("CNA_SQLITE_PATH")
        self.path = Path(configured or ".cna/runtime.sqlite3").resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # sqlite3's own context manager commits or rolls back but never closes, so every call leaked a
        # connection (two descriptors with WAL) until the long-running runtime hit its file limit.
        connection = sqlite3.connect(self.path, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _init(self) -> None:
        with self._lock, self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(run_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS provider_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT,
                    status TEXT NOT NULL,
                    request_json TEXT,
                    response_json TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE TABLE IF NOT EXISTS path_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(run_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS plugins (
                    plugin_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    risk_report TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS memory_records (
                    memory_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    taint_status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evolution_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    promotion_payload TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gauntlet_runs (
                    eval_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS capability_grants (
                    grant_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT
                );
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_sessions (
                    session_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    path_key TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcp_servers (
                    server_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcp_tool_policies (
                    tool_id TEXT PRIMARY KEY,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policy_bundles (
                    bundle_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS schema_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._migrate(connection)

    def _migrate(self, connection: sqlite3.Connection) -> None:
        row = connection.execute("SELECT value FROM schema_metadata WHERE key = 'schema_version'").fetchone()
        current = int(row["value"]) if row else 1
        if current < 2:
            legacy_plugins = 0
            plugin_rows = connection.execute("SELECT plugin_id, payload, risk_report FROM plugins").fetchall()
            for row in plugin_rows:
                payload = json.loads(row["payload"])
                risk_report = json.loads(row["risk_report"])
                if not payload.get("artifactChecksum"):
                    legacy_plugins += 1
                    payload["enabled"] = False
                    payload["quarantined"] = True
                    reasons = list(risk_report.get("deniedReasons") or [])
                    reason = "legacy plugin record is missing an installed artifact checksum; reinstall before enablement"
                    if reason not in reasons:
                        reasons.append(reason)
                    risk_report.update({"accepted": False, "deniedReasons": reasons, "quarantineOnly": True})
                    connection.execute(
                        "UPDATE plugins SET status = 'quarantined', payload = ?, risk_report = ?, updated_at = ? WHERE plugin_id = ?",
                        (json.dumps(payload), json.dumps(risk_report), _utc_now(), row["plugin_id"]),
                    )

            path_rows = connection.execute("SELECT payload FROM path_events").fetchall()
            legacy_path_events = sum(1 for row in path_rows if not json.loads(row["payload"]).get("keyFingerprint"))
            connection.execute(
                """
                INSERT INTO schema_metadata(key, value, updated_at)
                VALUES ('legacy_plugins_missing_artifacts', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (str(legacy_plugins), _utc_now()),
            )
            connection.execute(
                """
                INSERT INTO schema_metadata(key, value, updated_at)
                VALUES ('legacy_path_events_missing_key_fingerprints', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (str(legacy_path_events), _utc_now()),
            )

        connection.execute(
            """
            INSERT INTO schema_metadata(key, value, updated_at)
            VALUES ('schema_version', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (str(SCHEMA_VERSION), _utc_now()),
        )

    def schema_metadata(self) -> dict[str, str]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT key, value FROM schema_metadata").fetchall()
        return {str(row["key"]): str(row["value"]) for row in rows}

    def save_response(self, response: RunResponse) -> None:
        payload = json.dumps(response.model_dump(mode="json", by_alias=True))
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO runs(run_id, status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (response.run.runId, _enum_value(response.run.status), payload, now, now),
            )

    def load_response(self, run_id: str) -> RunResponse | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        return RunResponse.model_validate_json(row["payload"])

    def get_status(self, run_id: str) -> AgentStatus | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT status FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return AgentStatus(row["status"]) if row else None

    def set_status(self, run_id: str, status: AgentStatus) -> None:
        with self._lock:
            response = self.load_response(run_id)
            if response is None:
                return
            response.run.status = status
            if status in {AgentStatus.CANCELED, AgentStatus.COMPLETED, AgentStatus.FAILED, AgentStatus.BLOCKED}:
                response.run.completedAt = datetime.now(timezone.utc)
            self.save_response(response)

    def next_sequence(self, run_id: str) -> int:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT COALESCE(MAX(sequence), 0) AS value FROM events WHERE run_id = ?", (run_id,)).fetchone()
        return int(row["value"]) + 1

    def append_event(self, event: RunEvent) -> RunEvent:
        if event.sequence <= 0:
            event = event.model_copy(update={"sequence": self.next_sequence(event.runId)})
        payload = json.dumps(event.model_dump(mode="json", by_alias=True))
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO events(run_id, sequence, type, payload, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (event.runId, event.sequence, _enum_value(event.type), payload, now),
            )
        return event

    def list_events(self, run_id: str, after: int = 0, limit: int = 500) -> list[RunEvent]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload FROM events
                WHERE run_id = ? AND sequence > ?
                ORDER BY sequence ASC
                LIMIT ?
                """,
                (run_id, after, limit),
            ).fetchall()
        return [RunEvent.model_validate_json(row["payload"]) for row in rows]

    def save_provider_call(
        self,
        run_id: str,
        provider: str,
        model: str | None,
        status: str,
        request_json: dict[str, Any] | None = None,
        response_json: dict[str, Any] | None = None,
    ) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO provider_calls(run_id, provider, model, status, request_json, response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    provider,
                    model,
                    status,
                    json.dumps(request_json or {}),
                    json.dumps(response_json or {}),
                    _utc_now(),
                ),
            )

    def save_approval(self, approval: ApprovalRequest) -> None:
        payload = json.dumps(approval.model_dump(mode="json", by_alias=True))
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO approvals(approval_id, run_id, status, payload, created_at, resolved_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(approval_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    resolved_at = excluded.resolved_at
                """,
                (
                    approval.approvalId,
                    approval.runId,
                    _enum_value(approval.status),
                    payload,
                    approval.createdAt.isoformat(),
                    approval.resolvedAt.isoformat() if approval.resolvedAt else None,
                ),
            )

    def load_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        if row is None:
            return None
        return ApprovalRequest.model_validate_json(row["payload"])

    def resolve_approval(self, approval_id: str, approved: bool) -> ApprovalRequest | None:
        approval = self.load_approval(approval_id)
        if approval is None:
            return None
        approval.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED
        approval.resolvedAt = datetime.now(timezone.utc)
        self.save_approval(approval)
        return approval

    def create_system_approval(self, subject: str, action: str, reason: str, risk_tags: list[str] | None = None) -> ApprovalRequest:
        approval = ApprovalRequest(
            runId="system",
            reason=reason,
            riskTags=risk_tags or [],
            proposedAction=ActionProposal(
                kind=ActionKind.ASK_HUMAN,
                intent=reason,
                target=subject,
                params={"action": action},
                expectedGain=0.0,
                expectedCost=0.0,
                riskTags=risk_tags or [],
                requiresApproval=True,
            ),
        )
        self.save_approval(approval)
        return approval

    def list_approvals(self, status: ApprovalStatus | str | None = None, limit: int = 200) -> list[ApprovalRequest]:
        if status:
            status_value = _enum_value(status)
            with self._lock, self._connect() as connection:
                rows = connection.execute(
                    "SELECT payload FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status_value, limit),
                ).fetchall()
        else:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM approvals ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [ApprovalRequest.model_validate_json(row["payload"]) for row in rows]

    def latest_run_approval(self, run_id: str, status: ApprovalStatus | str = ApprovalStatus.APPROVED) -> ApprovalRequest | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload FROM approvals
                WHERE run_id = ? AND status = ?
                ORDER BY resolved_at DESC, created_at DESC
                LIMIT 1
                """,
                (run_id, _enum_value(status)),
            ).fetchone()
        return ApprovalRequest.model_validate_json(row["payload"]) if row else None

    def next_path_sequence(self, run_id: str) -> int:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT COALESCE(MAX(sequence), 0) AS value FROM path_events WHERE run_id = ?", (run_id,)).fetchone()
        return int(row["value"]) + 1

    def previous_path_signature(self, run_id: str) -> str | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT signature FROM path_events WHERE run_id = ? ORDER BY sequence DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        return str(row["signature"]) if row else None

    def append_path_event(self, event: PathEvent) -> PathEvent:
        # Redact before signing: whatever code path produced the event, the signed
        # record, and therefore the exported canonical path.json, never carries a credential or canary.
        event = _redact_event_data(event)
        if event.sequence <= 0:
            event = event.model_copy(update={"sequence": self.next_path_sequence(event.runId)})
        if event.previousSignature is None:
            event = event.model_copy(update={"previousSignature": self.previous_path_signature(event.runId)})
        verification_public_key = event.verificationPublicKey or ed25519_public_key()
        if event.keyFingerprint is None:
            event = event.model_copy(update={"keyFingerprint": verification_key_fingerprint(verification_public_key)})
        if event.verificationPublicKey is None:
            event = event.model_copy(update={"verificationPublicKey": verification_public_key})
        event = event.model_copy(
            update={
                "signatureAlgorithm": "ed25519",
                "signaturePayloadHash": sha256_json(event.model_dump(mode="json", by_alias=True, exclude={"signature", "signaturePayloadHash"})),
            }
        )
        signature = sign_json(event.model_dump(mode="json", by_alias=True, exclude={"signature"}))
        event = event.model_copy(update={"signature": signature, "signatureAlgorithm": signature_algorithm(signature)})
        payload = json.dumps(event.model_dump(mode="json", by_alias=True))
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO path_events(run_id, sequence, type, signature, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event.runId, event.sequence, _enum_value(event.type), event.signature, payload, _utc_now()),
            )
        return event

    def append_path_event_from_run_event(self, event: RunEvent) -> PathEvent:
        event_type = _path_event_type(event.type)
        payload = event.model_dump(mode="json", by_alias=True)
        return self.append_path_event(
            PathEvent(
                runId=event.runId,
                sequence=self.next_path_sequence(event.runId),
                type=event_type,
                subject="runtime",
                action=_enum_value(event.type),
                data={"message": event.message, "runEvent": payload},
                runEventId=event.eventId,
                step=event.step,
            )
        )

    def list_path_events(self, run_id: str) -> list[PathEvent]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload FROM path_events
                WHERE run_id = ?
                ORDER BY sequence ASC
                """,
                (run_id,),
            ).fetchall()
        return [PathEvent.model_validate_json(row["payload"]) for row in rows]

    def load_execution_path(self, run_id: str) -> ExecutionPath | None:
        response = self.load_response(run_id)
        if response is None:
            return None
        events = self.list_path_events(run_id)
        root_hash = sha256_json([event.signature for event in events]) if events else None
        return ExecutionPath(
            pathId=f"path_{run_id}",
            runId=run_id,
            status=response.run.status,
            events=events,
            rootHash=root_hash,
            startedAt=response.run.startedAt,
            completedAt=response.run.completedAt,
        )

    def load_path(self, path_key: str) -> ExecutionPath | None:
        response = self.load_response(path_key)
        if response is not None:
            return self.load_execution_path(path_key)

        events = self.list_path_events(path_key)
        if not events:
            return None
        root_hash = sha256_json([event.signature for event in events])
        # An agent session's path takes its status and times from the session, so a proof exported while the
        # session is still running says RUNNING (the seal signs these fields) instead of claiming COMPLETED.
        session = self.load_agent_session_by_path(path_key)
        if session is not None:
            return ExecutionPath(
                pathId=f"path_{path_key}",
                runId=path_key,
                status=session.status,
                events=events,
                rootHash=root_hash,
                startedAt=session.startedAt,
                completedAt=session.completedAt,
            )
        return ExecutionPath(
            pathId=f"path_{path_key}",
            runId=path_key,
            status=AgentStatus.COMPLETED,
            events=events,
            rootHash=root_hash,
            startedAt=events[0].timestamp,
            completedAt=events[-1].timestamp,
        )

    def list_path_index_items(self) -> list[PathIndexItem]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT run_id, payload FROM path_events
                ORDER BY run_id ASC, sequence ASC
                """
            ).fetchall()
            run_rows = connection.execute("SELECT run_id, status FROM runs").fetchall()

        statuses = {str(row["run_id"]): str(row["status"]) for row in run_rows}
        grouped: dict[str, list[PathEvent]] = {}
        for row in rows:
            grouped.setdefault(str(row["run_id"]), []).append(PathEvent.model_validate_json(row["payload"]))

        items: list[PathIndexItem] = []
        for path_key, events in grouped.items():
            first = events[0]
            latest = events[-1]
            items.append(
                PathIndexItem(
                    pathKey=path_key,
                    pathId=f"path_{path_key}",
                    runId=path_key if path_key in statuses else None,
                    subject=latest.subject or first.subject,
                    category=_path_category(path_key, events),
                    status=statuses.get(path_key, "completed"),
                    eventCount=len(events),
                    rootHash=sha256_json([event.signature for event in events]),
                    startedAt=first.timestamp,
                    updatedAt=latest.timestamp,
                    latestAction=latest.action,
                )
            )
        return sorted(items, key=lambda item: item.updatedAt, reverse=True)

    def summarize_path(self, path_key: str) -> PathSummary | None:
        path = self.load_path(path_key)
        if path is None:
            return None
        event_counts = Counter(_enum_value(event.type) for event in path.events)
        sandbox_modes = Counter(str(event.data.get("sandboxMode")) for event in path.events if event.data.get("sandboxMode"))
        taint_counts = Counter(str(event.data.get("taintStatus")) for event in path.events if event.data.get("taintStatus"))
        error_codes = Counter(str(event.data.get("errorCode")) for event in path.events if event.data.get("errorCode"))
        policy_blocks = sum(1 for event in path.events if event.policyDecision and not event.policyDecision.allowed)
        approvals = sum(1 for event in path.events if "approval" in event.action.lower() or event.data.get("approvalId"))
        duration_ms = 0
        if path.completedAt:
            duration_ms = max(0, int((path.completedAt - path.startedAt).total_seconds() * 1000))
        signature_status = self.verify_path_signature(path_key)
        return PathSummary(
            pathKey=path_key,
            eventCounts=dict(event_counts),
            policyBlocks=policy_blocks,
            approvals=approvals,
            sandboxModes=dict(sandbox_modes),
            taintCounts=dict(taint_counts),
            errorCodes=dict(error_codes),
            durationMs=duration_ms,
            signatureStatus=signature_status,
            verificationStatus=_verification_status(signature_status),
            reliabilitySignals={
                "events": float(len(path.events)),
                "policyBlocks": float(policy_blocks),
                "approvalCount": float(approvals),
                "errorCount": float(sum(error_codes.values())),
                "taintedOutputs": float(sum(taint_counts.values()) - taint_counts.get("clean", 0)),
            },
        )

    def verify_path_signature(self, path_key: str) -> PathSignatureStatus:
        """Pinned verification of a stored path (same rules as exported bundles; see proof.py)."""
        from .proof import verify_execution_path

        events = self.list_path_events(path_key)
        result = verify_execution_path(ExecutionPath.model_construct(pathId=f"path_{path_key}", runId=path_key, events=events))
        return PathSignatureStatus(
            valid=result.valid,
            checkedEvents=result.checkedEvents,
            reason=result.reason,
            signatureAlgorithm=result.signatureAlgorithm,
            publicVerifiable=result.publicVerifiable,
        )

    def save_plugin_record(self, manifest: PluginManifest, risk_report: PluginRiskReport) -> None:
        status = "enabled" if manifest.enabled else "quarantined" if manifest.quarantined else "disabled"
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO plugins(plugin_id, status, payload, risk_report, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    risk_report = excluded.risk_report,
                    updated_at = excluded.updated_at
                """,
                (
                    manifest.id,
                    status,
                    json.dumps(manifest.model_dump(mode="json", by_alias=True)),
                    json.dumps(risk_report.model_dump(mode="json", by_alias=True)),
                    now,
                    now,
                ),
            )

    def load_plugin_record(self, plugin_id: str) -> tuple[PluginManifest, PluginRiskReport] | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload, risk_report FROM plugins WHERE plugin_id = ?", (plugin_id,)).fetchone()
        if row is None:
            return None
        return PluginManifest.model_validate_json(row["payload"]), PluginRiskReport.model_validate_json(row["risk_report"])

    def list_plugin_records(self) -> list[tuple[PluginManifest, PluginRiskReport]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload, risk_report FROM plugins ORDER BY plugin_id ASC").fetchall()
        return [(PluginManifest.model_validate_json(row["payload"]), PluginRiskReport.model_validate_json(row["risk_report"])) for row in rows]

    def set_plugin_enabled(self, plugin_id: str, enabled: bool) -> PluginManifest | None:
        record = self.load_plugin_record(plugin_id)
        if record is None:
            return None
        manifest, report = record
        manifest = manifest.model_copy(update={"enabled": enabled, "quarantined": False if enabled else manifest.quarantined})
        self.save_plugin_record(manifest, report)
        return manifest

    def save_memory_record(self, record: MemoryRecord) -> MemoryRecord:
        record = record.model_copy(update={"updatedAt": datetime.now(timezone.utc)})
        payload = json.dumps(record.model_dump(mode="json", by_alias=True))
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO memory_records(memory_id, kind, taint_status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(memory_id) DO UPDATE SET
                    kind = excluded.kind,
                    taint_status = excluded.taint_status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (record.memoryId, record.kind, record.taintStatus, payload, record.createdAt.isoformat(), now),
            )
        return record

    def load_memory_record(self, memory_id: str) -> MemoryRecord | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM memory_records WHERE memory_id = ?", (memory_id,)).fetchone()
        return MemoryRecord.model_validate_json(row["payload"]) if row else None

    def list_memory_records(self, include_quarantined: bool = True) -> list[MemoryRecord]:
        clause = "" if include_quarantined else "WHERE taint_status != 'quarantined'"
        with self._lock, self._connect() as connection:
            rows = connection.execute(f"SELECT payload FROM memory_records {clause} ORDER BY updated_at DESC").fetchall()
        return [MemoryRecord.model_validate_json(row["payload"]) for row in rows]

    def search_memory_records(self, query: str, kinds: list[str] | None = None, include_quarantined: bool = False) -> list[MemoryRecord]:
        query_lower = query.lower()
        kind_set = set(kinds or [])
        records = self.list_memory_records(include_quarantined=include_quarantined)
        matches = []
        for record in records:
            if kind_set and record.kind not in kind_set:
                continue
            if not query_lower or query_lower in record.key.lower() or query_lower in record.value.lower():
                matches.append(record)
        return matches

    def quarantine_memory_record(self, memory_id: str) -> MemoryRecord | None:
        record = self.load_memory_record(memory_id)
        if record is None:
            return None
        record = record.model_copy(update={"taintStatus": "quarantined", "updatedAt": datetime.now(timezone.utc)})
        return self.save_memory_record(record)

    def save_evolution_proposal(self, proposal: EvolutionProposal, promotion: PromotionResult | None = None) -> EvolutionProposal:
        proposal = proposal.model_copy(update={"updatedAt": datetime.now(timezone.utc)})
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO evolution_proposals(proposal_id, status, payload, promotion_payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(proposal_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    promotion_payload = COALESCE(excluded.promotion_payload, evolution_proposals.promotion_payload),
                    updated_at = excluded.updated_at
                """,
                (
                    proposal.proposalId,
                    proposal.status,
                    json.dumps(proposal.model_dump(mode="json", by_alias=True)),
                    json.dumps(promotion.model_dump(mode="json", by_alias=True)) if promotion else None,
                    proposal.createdAt.isoformat(),
                    now,
                ),
            )
        return proposal

    def load_evolution_proposal(self, proposal_id: str) -> EvolutionProposal | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM evolution_proposals WHERE proposal_id = ?", (proposal_id,)).fetchone()
        return EvolutionProposal.model_validate_json(row["payload"]) if row else None

    def list_evolution_proposals(self) -> list[EvolutionProposal]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM evolution_proposals ORDER BY updated_at DESC").fetchall()
        return [EvolutionProposal.model_validate_json(row["payload"]) for row in rows]

    def save_gauntlet_run(self, run: GauntletRun) -> GauntletRun:
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO gauntlet_runs(eval_id, status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(eval_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (run.evalId, run.status, json.dumps(run.model_dump(mode="json", by_alias=True)), run.startedAt.isoformat(), now),
            )
        return run

    def load_gauntlet_run(self, eval_id: str) -> GauntletRun | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM gauntlet_runs WHERE eval_id = ?", (eval_id,)).fetchone()
        return GauntletRun.model_validate_json(row["payload"]) if row else None

    def list_gauntlet_runs(self) -> list[GauntletRun]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM gauntlet_runs ORDER BY updated_at DESC").fetchall()
        return [GauntletRun.model_validate_json(row["payload"]) for row in rows]

    def save_capability_grant(self, grant: CapabilityGrant) -> CapabilityGrant:
        payload = json.dumps(grant.model_dump(mode="json", by_alias=True))
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO capability_grants(grant_id, subject, capability, payload, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(grant_id) DO UPDATE SET
                    subject = excluded.subject,
                    capability = excluded.capability,
                    payload = excluded.payload,
                    expires_at = excluded.expires_at
                """,
                (
                    grant.grantId,
                    grant.subject,
                    grant.capability,
                    payload,
                    grant.issuedAt.isoformat(),
                    grant.expiresAt.isoformat() if grant.expiresAt else None,
                ),
            )
        return grant

    def load_capability_grant(self, grant_id: str) -> CapabilityGrant | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM capability_grants WHERE grant_id = ?", (grant_id,)).fetchone()
        return CapabilityGrant.model_validate_json(row["payload"]) if row else None

    def list_capability_grants(self, subject: str | None = None) -> list[CapabilityGrant]:
        if subject:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM capability_grants WHERE subject = ? ORDER BY created_at DESC", (subject,)).fetchall()
        else:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM capability_grants ORDER BY created_at DESC").fetchall()
        return [CapabilityGrant.model_validate_json(row["payload"]) for row in rows]

    def save_agent_manifest(self, manifest: AgentManifest) -> AgentManifest:
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO agents(agent_id, status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    manifest.agentId,
                    "enabled" if manifest.enabled else "disabled",
                    json.dumps(manifest.model_dump(mode="json", by_alias=True)),
                    now,
                    now,
                ),
            )
        return manifest

    def load_agent_manifest(self, agent_id: str) -> AgentManifest | None:
        normalized = _normalize_agent_id(agent_id)
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM agents WHERE agent_id = ?", (normalized,)).fetchone()
        return AgentManifest.model_validate_json(row["payload"]) if row else None

    def list_agent_manifests(self) -> list[AgentManifest]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM agents ORDER BY agent_id ASC").fetchall()
        return [AgentManifest.model_validate_json(row["payload"]) for row in rows]

    def save_agent_session(self, session: AgentSession) -> AgentSession:
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO agent_sessions(session_id, agent_id, status, path_key, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    status = excluded.status,
                    path_key = excluded.path_key,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    session.sessionId,
                    session.agentId,
                    _enum_value(session.status),
                    session.pathKey,
                    json.dumps(session.model_dump(mode="json", by_alias=True)),
                    session.startedAt.isoformat(),
                    now,
                ),
            )
        return session

    def load_agent_session(self, session_id: str) -> AgentSession | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM agent_sessions WHERE session_id = ?", (session_id,)).fetchone()
        return AgentSession.model_validate_json(row["payload"]) if row else None

    def load_agent_session_by_path(self, path_key: str) -> AgentSession | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM agent_sessions WHERE path_key = ? ORDER BY updated_at DESC LIMIT 1", (path_key,)
            ).fetchone()
        return AgentSession.model_validate_json(row["payload"]) if row else None

    def list_agent_sessions(self, agent_id: str | None = None) -> list[AgentSession]:
        if agent_id:
            normalized = _normalize_agent_id(agent_id)
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM agent_sessions WHERE agent_id = ? ORDER BY updated_at DESC", (normalized,)).fetchall()
        else:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM agent_sessions ORDER BY updated_at DESC").fetchall()
        return [AgentSession.model_validate_json(row["payload"]) for row in rows]

    def save_mcp_server(self, server: MCPServerManifest) -> MCPServerManifest:
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO mcp_servers(server_id, status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(server_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    server.serverId,
                    "enabled" if server.enabled else "disabled",
                    json.dumps(server.model_dump(mode="json", by_alias=True)),
                    now,
                    now,
                ),
            )
        return server

    def load_mcp_server(self, server_id: str) -> MCPServerManifest | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM mcp_servers WHERE server_id = ?", (server_id,)).fetchone()
        return MCPServerManifest.model_validate_json(row["payload"]) if row else None

    def list_mcp_servers(self) -> list[MCPServerManifest]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM mcp_servers ORDER BY server_id ASC").fetchall()
        return [MCPServerManifest.model_validate_json(row["payload"]) for row in rows]

    def set_mcp_server_enabled(self, server_id: str, enabled: bool) -> MCPServerManifest | None:
        server = self.load_mcp_server(server_id)
        if server is None:
            return None
        server = server.model_copy(update={"enabled": enabled})
        return self.save_mcp_server(server)

    def save_mcp_tool_policy(self, policy: MCPToolPolicy) -> MCPToolPolicy:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO mcp_tool_policies(tool_id, server_id, tool_name, payload, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tool_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    policy.toolId,
                    policy.serverId,
                    policy.toolName,
                    json.dumps(policy.model_dump(mode="json", by_alias=True)),
                    _utc_now(),
                ),
            )
        return policy

    def load_mcp_tool_policy(self, tool_id: str) -> MCPToolPolicy | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM mcp_tool_policies WHERE tool_id = ?", (tool_id,)).fetchone()
        return MCPToolPolicy.model_validate_json(row["payload"]) if row else None

    def list_mcp_tool_policies(self, server_id: str | None = None) -> list[MCPToolPolicy]:
        if server_id:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM mcp_tool_policies WHERE server_id = ? ORDER BY tool_name ASC", (server_id,)).fetchall()
        else:
            with self._lock, self._connect() as connection:
                rows = connection.execute("SELECT payload FROM mcp_tool_policies ORDER BY server_id ASC, tool_name ASC").fetchall()
        return [MCPToolPolicy.model_validate_json(row["payload"]) for row in rows]

    def save_policy_bundle(self, bundle: PolicyBundle) -> PolicyBundle:
        now = _utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO policy_bundles(bundle_id, status, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(bundle_id) DO UPDATE SET
                    status = excluded.status,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (bundle.bundleId, "active", json.dumps(bundle.model_dump(mode="json", by_alias=True)), now, now),
            )
        return bundle

    def load_policy_bundle(self, bundle_id: str) -> PolicyBundle | None:
        from .schemas import PolicyBundle

        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT payload FROM policy_bundles WHERE bundle_id = ?", (bundle_id,)).fetchone()
        return PolicyBundle.model_validate_json(row["payload"]) if row else None

    def list_policy_bundles(self) -> list[PolicyBundle]:
        from .schemas import PolicyBundle

        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM policy_bundles ORDER BY updated_at DESC").fetchall()
        return [PolicyBundle.model_validate_json(row["payload"]) for row in rows]


def _path_event_type(event_type: RunEventType) -> PathEventType:
    mapping = {
        RunEventType.PROPOSAL: PathEventType.PROPOSAL,
        RunEventType.GATE: PathEventType.POLICY_DECISION,
        RunEventType.TOOL_START: PathEventType.TOOL_CALL,
        RunEventType.TOOL_RESULT: PathEventType.TOOL_CALL,
        RunEventType.DIFF: PathEventType.DIFF,
        RunEventType.APPROVAL: PathEventType.POLICY_DECISION,
    }
    return mapping.get(RunEventType(event_type), PathEventType.RUN_EVENT)


def _path_category(path_key: str, events: list[PathEvent]) -> str:
    event_types = {_enum_value(event.type) for event in events}
    if path_key.startswith("agent_") or PathEventType.AGENT_SESSION.value in event_types:
        return "agent"
    if path_key.startswith("mcp_") or PathEventType.MCP_INVOCATION.value in event_types:
        return "mcp"
    if path_key.startswith("plugin_") or any(event_type.startswith("plugin_") for event_type in event_types):
        return "plugin"
    if PathEventType.MEMORY_WRITE.value in event_types or PathEventType.MEMORY_READ.value in event_types:
        return "memory"
    if PathEventType.PROMOTION_DECISION.value in event_types:
        return "evolution"
    return "run"


def _algorithm_label(algorithms: set[str]) -> str:
    algorithms.discard("unsigned")
    if not algorithms:
        return "unknown"
    if len(algorithms) == 1:
        value = next(iter(algorithms))
        return "legacy_hmac" if value == "hmac-sha256" else value
    return "mixed"


def _verification_status(status: PathSignatureStatus) -> str:
    if not status.valid:
        return "tampered" if status.checkedEvents else "unsigned"
    if status.signatureAlgorithm == "ed25519":
        return "verified"
    if status.signatureAlgorithm == "legacy_hmac":
        return "legacy_hmac"
    return "verified" if status.publicVerifiable else "legacy_hmac"


def _normalize_agent_id(agent_id: str) -> str:
    if agent_id in {"codex", "codex-cli"}:
        return "codex-cli"
    if agent_id in {"hermes", "hermes-cli"}:
        return "hermes"
    if agent_id in {"claude", "claude-code"}:
        return "claude-code"
    if agent_id in {"openclaw", "openclaw-gateway"}:
        return "openclaw"
    return agent_id


def _redact_event_data(event: PathEvent) -> PathEvent:
    from .secrets import scan_secrets

    labels: set[str] = set()

    def walk(value):
        if isinstance(value, str):
            result = scan_secrets(value)
            labels.update(result.labels)
            return result.redactedText
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, dict):
            return {key: walk(item) for key, item in value.items()}
        return value

    data = walk(event.data or {})
    if not labels:
        return event
    existing = data.get("redactionLabels") if isinstance(data.get("redactionLabels"), list) else []
    data["redactionLabels"] = sorted({*map(str, existing), *labels})
    return event.model_copy(update={"data": data})
