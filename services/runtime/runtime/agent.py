from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .constraints import ConstraintEngine
from .providers import (
    AgentMemory,
    MockPlanner,
    ProviderConfigurationError,
    ProviderResult,
    provider_from_config,
)
from .schemas import (
    ActionKind,
    ActionProposal,
    AgentRun,
    AgentStatus,
    ApprovalRequest,
    ApprovalStatus,
    GateDecision,
    ProviderConfig,
    RunEvent,
    RunEventType,
    RunRequest,
    RunResponse,
    ToolResult,
    ToolStatus,
    TraceEvent,
    ViabilityDecision,
)
from .storage import RunStore
from .tools import ToolRegistry, command_is_allowlisted, git_diff_with_untracked, patchset_requires_approval
from .workspace import WorkspaceError, WorkspaceManager

TERMINAL_STATUSES = {AgentStatus.COMPLETED, AgentStatus.FAILED, AgentStatus.BLOCKED, AgentStatus.CANCELED}


class AgentRuntime:
    def __init__(
        self,
        planner: Any | None = None,
        tools: ToolRegistry | None = None,
        store: RunStore | None = None,
        workspace_manager: WorkspaceManager | None = None,
    ) -> None:
        self.planner = planner
        self.tools = tools or ToolRegistry()
        self.store = store or RunStore()
        self.workspace_manager = workspace_manager or WorkspaceManager()

    @classmethod
    def for_provider(cls, provider: str) -> "AgentRuntime":
        if provider == "live":
            return cls()
        return cls(planner=MockPlanner())

    def run(self, request: RunRequest) -> RunResponse:
        response = self.start_run(request)
        if response.run.status in TERMINAL_STATUSES:
            return response
        return self.continue_run(response.run.runId)

    async def run_async(self, request: RunRequest) -> RunResponse:
        return await asyncio.to_thread(self.run, request)

    def start_run(self, request: RunRequest) -> RunResponse:
        provider_config = self._provider_config(request)
        budget = request.budget.model_copy(update={"remainingSteps": request.budget.maxSteps})
        source_cwd = str(Path(request.cwd).resolve())
        run = AgentRun(
            task=request.task,
            cwd=source_cwd,
            budget=budget,
            objective=self._objective(request.task),
            providerConfig=provider_config,
        )
        collective_prior = 0.0
        try:
            from .collective import prior_scar
            collective_prior = prior_scar()
        except Exception:
            pass
        constraints = ConstraintEngine().initial_snapshot(collective_prior=collective_prior)
        response = RunResponse(run=run, trace=[], constraints=constraints)

        try:
            workspace_ref, runtime_cwd = self.workspace_manager.prepare(source_cwd, run.runId, isolated=request.isolatedWorkspace)
            response.run.cwd = str(runtime_cwd)
            response.run.workspaceRef = workspace_ref
        except WorkspaceError as exc:
            response.run.status = AgentStatus.FAILED
            response.run.completedAt = datetime.now(timezone.utc)
            self._emit(response, RunEventType.ERROR, f"workspace setup failed: {exc}")
            self.store.save_response(response)
            return response

        self._emit(response, RunEventType.RUN_STARTED, f"run started in {response.run.cwd}")
        self.store.save_response(response)
        return response

    def continue_run(self, run_id: str) -> RunResponse:
        response = self.store.load_response(run_id)
        if response is None:
            raise KeyError(f"run not found: {run_id}")
        if response.run.status in TERMINAL_STATUSES:
            return self._hydrate_events(response)

        try:
            provider = self.planner or provider_from_config(response.run.providerConfig)
        except ProviderConfigurationError as exc:
            response.run.status = AgentStatus.FAILED
            response.run.completedAt = datetime.now(timezone.utc)
            self._emit(response, RunEventType.ERROR, str(exc))
            self.store.save_response(response)
            return response

        memory = self._memory_from_trace(response.trace)
        constraints = response.constraints
        engine = self._engine_from_trace(response.trace, constraints)

        for step in range(response.run.currentStep + 1, response.run.budget.maxSteps + 1):
            if self.store.get_status(run_id) == AgentStatus.CANCELED:
                response.run.status = AgentStatus.CANCELED
                response.run.completedAt = datetime.now(timezone.utc)
                self._emit(response, RunEventType.CANCELED, "run canceled by operator", step=step)
                self.store.save_response(response)
                return response

            response.run.currentStep = step
            response.run.budget.remainingSteps = max(0, response.run.budget.maxSteps - step)

            approved_approval = self._approved_resume_approval(run_id)
            if approved_approval is not None:
                provider_result = ProviderResult(
                    proposal=approved_approval.proposedAction.model_copy(update={"requiresApproval": False}),
                    raw={"approvedApprovalId": approved_approval.approvalId},
                )
            else:
                try:
                    provider_result = provider.propose(response.run.task, response.run.cwd, constraints, memory)
                except ProviderConfigurationError as exc:
                    response.run.status = AgentStatus.FAILED
                    response.run.completedAt = datetime.now(timezone.utc)
                    self._emit(response, RunEventType.ERROR, str(exc), step=step)
                    self.store.save_response(response)
                    return response
                except Exception as exc:
                    provider_result = ProviderResult(
                        proposal=ActionProposal(
                            kind=ActionKind.ASK_HUMAN,
                            intent=f"provider call failed and runtime refused to guess: {exc}",
                            target=response.run.cwd,
                            riskTags=["provider_error"],
                            requiresApproval=True,
                        )
                    )

            proposal = provider_result.proposal if isinstance(provider_result, ProviderResult) else provider_result
            deltas = provider_result.deltas if isinstance(provider_result, ProviderResult) else []
            for delta in deltas:
                self._emit(response, RunEventType.PROVIDER_DELTA, delta[:400], step=step, data={"delta": delta})

            approval_data = {"approvedApprovalId": approved_approval.approvalId, "approvalResume": True} if approved_approval else None
            decision = self.decide(proposal, constraints, memory, cwd=response.run.cwd, approved=approved_approval is not None)
            self._emit(response, RunEventType.PROPOSAL, proposal.intent, step=step, data=approval_data, proposal=proposal)
            self._emit(response, RunEventType.GATE, decision.reason, step=step, data=approval_data, proposal=proposal, decision=decision, constraints=constraints)

            if decision.decision == GateDecision.ALLOW:
                executable = self._prepare_executable_proposal(proposal, response.run)
                self._emit(response, RunEventType.TOOL_START, f"{self._tool_name(executable)} started", step=step, data=approval_data, proposal=executable)
                observation = self.tools.execute(response.run.cwd, executable)
            else:
                status = ToolStatus.BLOCKED if decision.decision in {GateDecision.BLOCK, GateDecision.ASK_HUMAN} else ToolStatus.SKIPPED
                observation = ToolResult(
                    tool=self._tool_name(proposal),
                    ok=False,
                    status=status,
                    error=decision.reason,
                )
                if decision.recoveryAction:
                    memory.pending_recovery = decision.recoveryAction

            if decision.decision == GateDecision.ASK_HUMAN:
                approval = ApprovalRequest(
                    runId=run_id,
                    reason=decision.reason,
                    riskTags=proposal.riskTags,
                    proposedAction=proposal,
                )
                self.store.save_approval(approval)
                self._emit(response, RunEventType.APPROVAL, approval.reason, step=step, proposal=proposal, decision=decision, approval=approval)

            hard_violation = decision.decision == GateDecision.BLOCK and proposal.kind == ActionKind.TEST
            info_gain = self._info_gain(proposal, observation)
            constraints = engine.apply_step(
                before=constraints,
                kind=ActionKind(proposal.kind),
                decision=GateDecision(decision.decision),
                ok=observation.ok,
                expected_gain=proposal.expectedGain,
                expected_cost=proposal.expectedCost,
                info_gain=info_gain,
                hard_violation=hard_violation,
            )
            response.constraints = constraints
            self._update_memory(memory, proposal, observation)

            event = TraceEvent(
                step=step,
                proposal=proposal,
                decision=decision,
                observation=observation,
                constraints=constraints,
                citations=observation.citations,
                changedFiles=observation.changedFiles,
                text=self._event_text(proposal, decision, observation, constraints),
            )
            response.trace.append(event)
            self._emit(
                response,
                RunEventType.TOOL_RESULT,
                event.text,
                step=step,
                data=approval_data,
                proposal=proposal,
                decision=decision,
                observation=observation,
                constraints=constraints,
                patchSet=observation.patchSet,
            )
            if observation.changedFiles:
                self._emit(response, RunEventType.DIFF, ", ".join(observation.changedFiles), step=step, data=approval_data, patchSet=observation.patchSet)

            if observation.artifact:
                response.run.artifacts.append(observation.artifact)
            if constraints.breathingState == "COLLAPSED":
                response.run.status = AgentStatus.FAILED
                try:
                    from .collective import inscribe_collapse
                    inscribe_collapse(
                        session_id=run_id,
                        final_lambda=constraints.lambda_,
                        final_gamma=constraints.gamma,
                        final_theta=constraints.theta,
                        final_scar=constraints.scar,
                        failure_reason=event.text[:200],
                        task=response.run.task,
                    )
                except Exception:
                    pass
                break
            if decision.decision == GateDecision.ASK_HUMAN:
                response.run.status = AgentStatus.WAITING_FOR_HUMAN
                break
            if decision.decision == GateDecision.BLOCK:
                response.run.status = AgentStatus.BLOCKED
                break
            if proposal.kind == ActionKind.FINISH and observation.ok:
                response.run.status = AgentStatus.COMPLETED
                break

            self.store.save_response(response)
        else:
            response.run.status = AgentStatus.FAILED

        response.run.completedAt = datetime.now(timezone.utc)
        final_type = RunEventType.COMPLETED if response.run.status == AgentStatus.COMPLETED else RunEventType.ERROR
        self._emit(response, final_type, f"run finished with status {response.run.status}")
        self.store.save_response(response)
        return response

    def resume_run(self, run_id: str) -> RunResponse:
        response = self.store.load_response(run_id)
        if response is None:
            raise KeyError(f"run not found: {run_id}")
        if response.run.status not in TERMINAL_STATUSES:
            response.run.status = AgentStatus.RUNNING
            response.run.completedAt = None
            self.store.save_response(response)
        return self.continue_run(run_id)

    def cancel_run(self, run_id: str) -> None:
        self.store.set_status(run_id, AgentStatus.CANCELED)

    def diff_for_run(self, run_id: str) -> str:
        response = self.store.load_response(run_id)
        if response is None:
            raise KeyError(f"run not found: {run_id}")
        output, _ = git_diff_with_untracked(Path(response.run.cwd))
        return output

    def decide(self, proposal: ActionProposal, constraints, memory: AgentMemory, cwd: str | None = None, approved: bool = False) -> ViabilityDecision:
        projected = ConstraintEngine().project(constraints, ActionKind(proposal.kind), proposal.expectedGain, proposal.expectedCost)
        kind = ActionKind(proposal.kind)

        if kind == ActionKind.ASK_HUMAN:
            return ViabilityDecision(
                decision=GateDecision.ASK_HUMAN,
                reason=proposal.intent or "provider requested human input",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ASK_HUMAN,
            )

        if proposal.requiresApproval and not approved:
            return ViabilityDecision(
                decision=GateDecision.ASK_HUMAN,
                reason="proposal requires human approval before execution",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ASK_HUMAN,
            )

        if kind == ActionKind.TEST:
            allowed, reason, _ = command_is_allowlisted(str(proposal.params.get("command") or ""))
            if not allowed:
                return ViabilityDecision(
                    decision=GateDecision.BLOCK,
                    reason=reason or "shell command is not allowlisted",
                    constraintsBefore=constraints,
                    projectedConstraints=projected,
                    recoveryAction=ActionKind.ASK_HUMAN,
                )

        if kind == ActionKind.PATCH and cwd and proposal.params.get("unifiedDiff"):
            patch_set = patchset_requires_approval(cwd, str(proposal.params["unifiedDiff"]))
            if patch_set.validationStatus == "blocked":
                return ViabilityDecision(
                    decision=GateDecision.BLOCK,
                    reason=patch_set.reason or "patch validation failed",
                    constraintsBefore=constraints,
                    projectedConstraints=projected,
                    recoveryAction=ActionKind.ASK_HUMAN,
                )
            if patch_set.requiresApproval and not approved:
                return ViabilityDecision(
                    decision=GateDecision.ASK_HUMAN,
                    reason=patch_set.reason or "patch requires approval",
                    constraintsBefore=constraints,
                    projectedConstraints=projected,
                    recoveryAction=ActionKind.ASK_HUMAN,
                )

        if constraints.scar > 0.82 or constraints.mirror < 0.055:
            return ViabilityDecision(
                decision=GateDecision.ASK_HUMAN,
                reason="scar or mirror crossed the human-review threshold",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ASK_HUMAN,
            )

        # DREAMING: ontological coherence lost — actions have drifted from goal
        # Recovery: ALIGN before any further execution
        if constraints.breathingState == "DREAMING" and kind not in {
            ActionKind.ALIGN, ActionKind.REST, ActionKind.WITHDRAW, ActionKind.ASK_HUMAN
        }:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason=f"dreaming state (Ψ={getattr(constraints, 'psi', '?'):.3f}): actions have drifted from objective — align before continuing",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ALIGN,
            )

        if constraints.lambda_ < 0.34 and kind not in {ActionKind.ORIENT, ActionKind.BIND, ActionKind.REST, ActionKind.WITHDRAW, ActionKind.ASK_HUMAN}:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason="low Lambda gates action into orient before write or verification",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ORIENT,
            )

        if constraints.gamma < 0.34 and kind not in {ActionKind.BIND, ActionKind.REST, ActionKind.WITHDRAW, ActionKind.ASK_HUMAN}:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason="low Gamma gates action into bind before continuing",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.BIND,
            )

        high_cost = kind in {ActionKind.PATCH, ActionKind.TEST, ActionKind.EXPLORE}
        if constraints.theta < 0.28 and high_cost:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason="low Theta prevents high-cost action until reserve recovers",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.REST,
            )

        if kind == ActionKind.PATCH and memory.context_files < 1 and not approved:
            return ViabilityDecision(
                decision=GateDecision.DEFER,
                reason="patch deferred until at least one concrete file has been read",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.BIND,
            )

        recovery_kind = kind in {ActionKind.WITHDRAW, ActionKind.REST, ActionKind.BIND, ActionKind.ORIENT, ActionKind.ASK_HUMAN}
        if not recovery_kind and sum(1 for item in memory.__dict__.get("_recent_failures", []) if item) >= 2:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason="repeated tool failures trigger withdrawal before continuing",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.WITHDRAW,
            )

        if projected.breathingState == "COLLAPSED" or min(projected.lambda_, projected.gamma, projected.theta) < 0.08:
            return ViabilityDecision(
                decision=GateDecision.BLOCK,
                reason="projected constraints leave the viable set",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.ASK_HUMAN,
            )

        if projected.breathingState == "CHAOTIC" and high_cost:
            return ViabilityDecision(
                decision=GateDecision.RECOVER,
                reason="projected chaotic state requires withdrawal before high-cost action",
                constraintsBefore=constraints,
                projectedConstraints=projected,
                recoveryAction=ActionKind.WITHDRAW,
            )

        return ViabilityDecision(
            decision=GateDecision.ALLOW,
            reason="projected state remains viable",
            constraintsBefore=constraints,
            projectedConstraints=projected,
        )

    def _approved_resume_approval(self, run_id: str) -> ApprovalRequest | None:
        approval = self.store.latest_run_approval(run_id, ApprovalStatus.APPROVED)
        if approval is None:
            return None
        for event in self.store.list_events(run_id):
            if event.type == RunEventType.TOOL_RESULT and event.data.get("approvedApprovalId") == approval.approvalId:
                return None
        return approval

    def _provider_config(self, request: RunRequest) -> ProviderConfig:
        if request.providerConfig:
            provider = request.providerConfig.provider or request.provider
            return request.providerConfig.model_copy(update={"provider": provider, "live": provider != "mock"})
        provider = request.provider
        return ProviderConfig(provider=provider, live=provider != "mock")

    def _prepare_executable_proposal(self, proposal: ActionProposal, run: AgentRun) -> ActionProposal:
        if proposal.kind != ActionKind.FINISH:
            return proposal
        params = dict(proposal.params)
        params.setdefault("directory", f".cna/artifacts/{run.runId}")
        return proposal.model_copy(update={"params": params})

    def _emit(
        self,
        response: RunResponse,
        event_type: RunEventType,
        message: str,
        step: int | None = None,
        data: dict[str, Any] | None = None,
        proposal: ActionProposal | None = None,
        decision: ViabilityDecision | None = None,
        observation: ToolResult | None = None,
        constraints: Any | None = None,
        patchSet: Any | None = None,
        approval: ApprovalRequest | None = None,
    ) -> RunEvent:
        event = RunEvent(
            runId=response.run.runId,
            sequence=0,
            type=event_type,
            message=message,
            step=step,
            data=data or {},
            proposal=proposal,
            decision=decision,
            observation=observation,
            constraints=constraints,
            patchSet=patchSet,
            approval=approval,
        )
        saved = self.store.append_event(event)
        self.store.append_path_event_from_run_event(saved)
        response.events.append(saved)
        return saved

    def _hydrate_events(self, response: RunResponse) -> RunResponse:
        response.events = self.store.list_events(response.run.runId)
        return response

    def _engine_from_trace(self, trace: list[TraceEvent], constraints) -> ConstraintEngine:
        engine = ConstraintEngine()
        engine.state.lambda_ = constraints.lambda_
        engine.state.gamma = constraints.gamma
        engine.state.theta = constraints.theta
        engine.state.scar = constraints.scar
        engine.state.psi = getattr(constraints, "psi", 0.65)
        engine.state.omega = getattr(constraints, "omega", 0.50)
        engine.state.mirror_history = [event.constraints.mirror for event in trace][-32:] or [constraints.mirror]
        engine.state.failure_window = [not event.observation.ok for event in trace][-6:]
        engine.state.proposal_window = [str(event.proposal.kind) for event in trace][-8:]
        engine.state.recovery_latency = constraints.recoveryLatency
        return engine

    def _memory_from_trace(self, trace: list[TraceEvent]) -> AgentMemory:
        memory = AgentMemory()
        for event in trace:
            self._update_memory(memory, event.proposal, event.observation)
        return memory

    def _update_memory(self, memory: AgentMemory, proposal: ActionProposal, observation: ToolResult) -> None:
        kind = ActionKind(proposal.kind)
        recent = list(memory.__dict__.get("_recent_failures", []))
        recent.append(not observation.ok)
        memory.__dict__["_recent_failures"] = recent[-4:]

        memory.last_failed = not observation.ok
        if kind in {ActionKind.WITHDRAW, ActionKind.REST, ActionKind.BIND, ActionKind.ORIENT} and observation.ok:
            memory.recovery_since_failure = True
            memory.__dict__["_recent_failures"] = []
        elif observation.ok and kind in {ActionKind.PATCH, ActionKind.TEST}:
            memory.recovery_since_failure = False

        if kind in {ActionKind.ORIENT, ActionKind.EXPLORE, ActionKind.FORAGE} and observation.ok:
            memory.searched = True
            for line in observation.output.splitlines():
                if ":" not in line:
                    continue
                path = line.split(":", 1)[0].removeprefix("./")
                if path and path not in memory.search_results:
                    memory.search_results.append(path)

        if kind == ActionKind.BIND and observation.ok:
            path = str(proposal.params.get("path") or proposal.target).removeprefix("./")
            memory.read_files[path] = observation.output

        if kind == ActionKind.PATCH and observation.ok:
            memory.patch_applied = True

        if kind == ActionKind.TEST:
            if "induced_failure" in proposal.riskTags:
                memory.induced_failure_used = True
            if observation.ok:
                memory.tests_passed = True

        if observation.artifact:
            memory.artifacts.append(observation.artifact)
        for citation in observation.citations:
            if citation not in memory.citations:
                memory.citations.append(citation)

    def _info_gain(self, proposal: ActionProposal, observation: ToolResult) -> float:
        if not observation.ok:
            return 0.0
        kind = ActionKind(proposal.kind)
        if kind in {ActionKind.ORIENT, ActionKind.EXPLORE, ActionKind.FORAGE}:
            return min(0.2, max(0.03, len(observation.output.splitlines()) * 0.01))
        if kind == ActionKind.BIND:
            return 0.12
        if kind == ActionKind.TEST:
            return 0.16 if observation.ok else 0.02
        return 0.03

    def _tool_name(self, proposal: ActionProposal) -> str:
        mapping = {
            ActionKind.ORIENT: "repo_search",
            ActionKind.BIND: "repo_read",
            ActionKind.EXPLORE: "source_fetch",
            ActionKind.FORAGE: "repo_search",
            ActionKind.PATCH: "apply_patch",
            ActionKind.TEST: "run_shell",
            ActionKind.GIT_STATUS: "git_status",
            ActionKind.GIT_DIFF: "git_diff",
            ActionKind.FINISH: "artifact_write",
            ActionKind.REST: "rest",
            ActionKind.WITHDRAW: "withdraw",
            ActionKind.ASK_HUMAN: "approval_request",
            ActionKind.ALIGN: "align_objective",
        }
        return mapping[ActionKind(proposal.kind)]

    def _event_text(self, proposal: ActionProposal, decision: ViabilityDecision, observation: ToolResult, constraints) -> str:
        status = "ok" if observation.ok else observation.status
        changed = f" Changed: {', '.join(observation.changedFiles)}." if observation.changedFiles else ""
        psi = getattr(constraints, "psi", None)
        omega = getattr(constraints, "omega", None)
        manifold_fields = ""
        if psi is not None and omega is not None:
            manifold_fields = f" Ψ={psi:.3f} Ω={omega:.3f}"
        return (
            f"{proposal.kind} -> {decision.decision}: {decision.reason}. "
            f"Tool {observation.tool} {status}. M={constraints.mirror:.3f},{manifold_fields} "
            f"state={constraints.breathingState}.{changed}"
        )

    def _objective(self, task: str) -> str:
        return f"Complete the task while preserving Lambda/Gamma/Theta viability and emitting an auditable trace: {task}"
