from __future__ import annotations

from dataclasses import dataclass, field
from statistics import mean

from .manifold import ConstraintPoint, constraint_potential, geodesic_distance, manifold_mirror
from .schemas import ActionKind, BreathingState, ConstraintSnapshot, GateDecision


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def variance(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    center = mean(values)
    return sum((value - center) ** 2 for value in values) / len(values)


def lag1_autocorrelation(values: list[float]) -> float:
    if len(values) < 4:
        return 0.0
    x = values[:-1]
    y = values[1:]
    mx = mean(x)
    my = mean(y)
    vx = sum((value - mx) ** 2 for value in x)
    vy = sum((value - my) ** 2 for value in y)
    if vx == 0 or vy == 0:
        return 0.0
    cov = sum((a - mx) * (b - my) for a, b in zip(x, y, strict=True))
    return max(-1.0, min(1.0, cov / ((vx * vy) ** 0.5)))


@dataclass
class ConstraintEngineState:
    lambda_: float = 0.72
    gamma: float = 0.72
    theta: float = 0.72
    scar: float = 0.0
    psi: float = 0.65    # Ψ: ontological coherence
    omega: float = 0.50  # Ω: temporal depth / foresight
    mirror_history: list[float] = field(default_factory=list)
    recovery_latency: int = 0
    progress_window: list[float] = field(default_factory=list)
    proposal_window: list[str] = field(default_factory=list)
    failure_window: list[bool] = field(default_factory=list)
    prediction_errors: list[float] = field(default_factory=list)  # for Ω tracking
    hard_violation: bool = False


class ConstraintEngine:
    def __init__(self) -> None:
        self.state = ConstraintEngineState()

    def initial_snapshot(self, collective_prior: float = 0.0) -> ConstraintSnapshot:
        """
        Create the initial constraint snapshot for a new run.

        collective_prior: additional scar inherited from collective memory
        (from collective.prior_scar()). Applied before the first snapshot
        so the session starts with awareness of past civilizational failures.
        """
        if collective_prior > 0.0:
            self.state.scar = clamp(self.state.scar + collective_prior)
        snapshot = self._snapshot(progress=0.02, info_gain=0.0)
        self.state.mirror_history = [snapshot.mirror]
        return snapshot

    def project(self, snapshot: ConstraintSnapshot, kind: ActionKind, expected_gain: float, expected_cost: float) -> ConstraintSnapshot:
        lambda_ = snapshot.lambda_
        gamma = snapshot.gamma
        theta = snapshot.theta
        scar = snapshot.scar
        psi = getattr(snapshot, "psi", self.state.psi)
        omega = getattr(snapshot, "omega", self.state.omega)

        if kind == ActionKind.ORIENT:
            lambda_ += 0.09 + expected_gain * 0.06
            gamma += 0.01
            theta -= 0.03 + expected_cost * 0.04
            psi += 0.02   # ORIENT anchors goal → evidence
        elif kind == ActionKind.BIND:
            gamma += 0.08 + expected_gain * 0.05
            lambda_ += 0.02
            theta -= 0.025 + expected_cost * 0.04
            psi += 0.01
        elif kind == ActionKind.REST:
            theta += 0.15
            gamma += 0.025
            scar -= 0.03
        elif kind == ActionKind.WITHDRAW:
            lambda_ += 0.04
            gamma += 0.05
            theta += 0.08
            scar -= 0.025
        elif kind == ActionKind.EXPLORE:
            lambda_ += 0.05 + expected_gain * 0.05
            gamma -= 0.015
            theta -= 0.07 + expected_cost * 0.04
            psi += 0.01   # exploration can reconnect to goal
        elif kind == ActionKind.FORAGE:
            theta += 0.04 + expected_gain * 0.05
            lambda_ -= 0.035
            gamma -= 0.035
            psi -= 0.015  # unfocused foraging erodes coherence
        elif kind == ActionKind.PATCH:
            lambda_ -= 0.045 + expected_cost * 0.04
            gamma += 0.05 + expected_gain * 0.04
            theta -= 0.11 + expected_cost * 0.08
        elif kind == ActionKind.TEST:
            lambda_ += 0.05 + expected_gain * 0.04
            gamma += 0.035
            theta -= 0.075 + expected_cost * 0.05
            omega += 0.02  # testing improves prediction accuracy
        elif kind == ActionKind.FINISH:
            gamma += 0.02
            theta -= 0.015
        elif kind == ActionKind.ASK_HUMAN:
            theta += 0.015
        elif kind == ActionKind.ALIGN:
            # ALIGN: restore ontological coherence
            # Forces the agent to reconcile its current actions with its objective
            psi += 0.13 + expected_gain * 0.05
            lambda_ += 0.03   # re-anchors evidence to goal context
            theta -= 0.06 + expected_cost * 0.03
            omega += 0.01     # alignment improves future prediction

        return self._compose(
            lambda_=lambda_,
            gamma=gamma,
            theta=theta,
            scar=scar,
            psi=psi,
            omega=omega,
            mirror_history=[*self.state.mirror_history, snapshot.mirror],
            recovery_latency=snapshot.recoveryLatency,
            progress=expected_gain,
            info_gain=expected_gain if kind in {ActionKind.ORIENT, ActionKind.BIND, ActionKind.TEST, ActionKind.ALIGN} else 0.0,
            proposal_kind=kind.value,
            failures=sum(1 for item in self.state.failure_window if item),
            hard_violation=False,
            projected=True,
        )

    def apply_step(
        self,
        before: ConstraintSnapshot,
        kind: ActionKind,
        decision: GateDecision,
        ok: bool,
        expected_gain: float,
        expected_cost: float,
        info_gain: float,
        hard_violation: bool = False,
    ) -> ConstraintSnapshot:
        projected = self.project(before, kind, expected_gain, expected_cost)
        lambda_ = projected.lambda_
        gamma = projected.gamma
        theta = projected.theta
        scar = projected.scar
        psi = projected.psi
        omega = projected.omega

        if decision != GateDecision.ALLOW:
            gamma -= 0.02
            theta -= 0.01
            if decision in {GateDecision.BLOCK, GateDecision.ASK_HUMAN}:
                scar += 0.035

        if ok:
            if kind in {ActionKind.ORIENT, ActionKind.BIND, ActionKind.REST, ActionKind.WITHDRAW, ActionKind.TEST}:
                scar -= 0.012
        else:
            lambda_ -= 0.055
            gamma -= 0.045
            theta -= 0.035
            scar += 0.055

        mirror_probe = self._mirror(lambda_, gamma, theta, scar)
        if mirror_probe < 0.16 and theta < 0.28:
            scar += 0.045

        # --- Ψ (ontological coherence) update ---
        # Rises with diverse, successful action sequences.
        # Falls when the agent cycles without variety.
        window = [*self.state.proposal_window, kind.value][-8:]
        unique_count = len(set(window))
        diversity = unique_count / max(len(window), 1)

        if ok:
            if kind == ActionKind.ALIGN:
                psi = clamp(psi + 0.12)
            elif diversity > 0.45:
                psi = clamp(psi + 0.02)
            elif diversity < 0.25:
                psi = clamp(psi - 0.03)
        else:
            if len(window) >= 3 and len(set(window[-3:])) == 1:
                psi = clamp(psi - 0.05)

        # Natural drift toward equilibrium (0.65)
        psi = clamp(psi + 0.004 * (0.65 - psi))

        # --- Ω (temporal depth) update ---
        # Rises when expected_gain accurately predicts info_gain.
        # Falls when the agent consistently misjudges outcomes.
        if expected_gain > 0.0 or info_gain > 0.0:
            norm = max(expected_gain, info_gain, 0.01)
            pred_error = abs(expected_gain - info_gain) / norm
            self.state.prediction_errors = [*self.state.prediction_errors, pred_error][-8:]

        if len(self.state.prediction_errors) >= 3:
            mean_error = mean(self.state.prediction_errors)
            if mean_error < 0.15:
                omega = clamp(omega + 0.03)
            elif mean_error > 0.50:
                omega = clamp(omega - 0.04)

        # Natural drift toward 0.50 (unknown foresight is the default)
        omega = clamp(omega + 0.002 * (0.50 - omega))

        self.state.lambda_ = clamp(lambda_)
        self.state.gamma = clamp(gamma)
        self.state.theta = clamp(theta)
        self.state.scar = clamp(scar)
        self.state.psi = clamp(psi)
        self.state.omega = clamp(omega)
        self.state.progress_window = [*self.state.progress_window, expected_gain if ok else 0.0][-8:]
        self.state.proposal_window = [*self.state.proposal_window, kind.value][-8:]
        self.state.failure_window = [*self.state.failure_window, not ok][-6:]
        self.state.hard_violation = hard_violation

        snapshot = self._snapshot(progress=expected_gain if ok else 0.0, info_gain=info_gain, proposal_kind=kind.value)
        self.state.mirror_history = [*self.state.mirror_history, snapshot.mirror][-32:]
        if snapshot.breathingState in (BreathingState.BREATHING, BreathingState.TRANSCENDENT):
            self.state.recovery_latency = 0
        elif kind in {ActionKind.REST, ActionKind.WITHDRAW, ActionKind.ORIENT, ActionKind.BIND, ActionKind.ALIGN}:
            self.state.recovery_latency = max(0, self.state.recovery_latency - 1)
        else:
            self.state.recovery_latency += 1

        return self._snapshot(progress=expected_gain if ok else 0.0, info_gain=info_gain, proposal_kind=kind.value)

    def _snapshot(self, progress: float, info_gain: float, proposal_kind: str | None = None) -> ConstraintSnapshot:
        return self._compose(
            lambda_=self.state.lambda_,
            gamma=self.state.gamma,
            theta=self.state.theta,
            scar=self.state.scar,
            psi=self.state.psi,
            omega=self.state.omega,
            mirror_history=self.state.mirror_history,
            recovery_latency=self.state.recovery_latency,
            progress=progress,
            info_gain=info_gain,
            proposal_kind=proposal_kind,
            failures=sum(1 for item in self.state.failure_window if item),
            hard_violation=self.state.hard_violation,
        )

    def _compose(
        self,
        lambda_: float,
        gamma: float,
        theta: float,
        scar: float,
        mirror_history: list[float],
        recovery_latency: int,
        progress: float,
        info_gain: float,
        psi: float = 0.65,
        omega: float = 0.50,
        proposal_kind: str | None = None,
        failures: int = 0,
        hard_violation: bool = False,
        projected: bool = False,
    ) -> ConstraintSnapshot:
        lambda_ = clamp(lambda_)
        gamma = clamp(gamma)
        theta = clamp(theta)
        scar = clamp(scar)
        psi = clamp(psi)
        omega = clamp(omega)
        mirror = self._mirror(lambda_, gamma, theta, scar)
        history = [*mirror_history, mirror][-32:]
        mirror_variance = variance(history)
        autocorrelation = lag1_autocorrelation(history)
        warnings = self._warnings(lambda_, gamma, theta, scar, mirror, mirror_variance, autocorrelation, recovery_latency, failures, psi, omega)
        breathing_state = self._classify(
            lambda_=lambda_,
            gamma=gamma,
            theta=theta,
            scar=scar,
            mirror=mirror,
            mirror_variance=mirror_variance,
            autocorrelation=autocorrelation,
            recovery_latency=recovery_latency,
            progress=progress,
            info_gain=info_gain,
            proposal_kind=proposal_kind,
            failures=failures,
            hard_violation=hard_violation,
            projected=projected,
            psi=psi,
            omega=omega,
        )

        # Manifold geometry enrichment
        cp = ConstraintPoint(lambda_=lambda_, gamma=gamma, theta=theta, scar=scar, psi=psi, omega=omega)
        geo_dist = geodesic_distance(cp)
        pot = constraint_potential(cp)
        mm = manifold_mirror(cp)

        return ConstraintSnapshot(
            lambda_=lambda_,
            gamma=gamma,
            theta=theta,
            mirror=mirror,
            mirrorVariance=mirror_variance,
            breathingState=breathing_state,
            scar=scar,
            recoveryLatency=recovery_latency,
            autocorrelation=autocorrelation,
            warnings=warnings,
            psi=round(psi, 4),
            omega=round(omega, 4),
            geodesicDistance=round(geo_dist, 4),
            constraintPotential=round(pot, 4),
            manifoldMirror=round(mm, 4),
        )

    def _mirror(self, lambda_: float, gamma: float, theta: float, scar: float) -> float:
        values = [clamp(lambda_), clamp(gamma), clamp(theta)]
        center = mean(values)
        spread = variance(values) ** 0.5
        coupling = clamp(1 - (spread / center if center else 1))
        return clamp(values[0] * values[1] * values[2] * coupling * (1 - clamp(scar) * 0.65))

    def _classify(
        self,
        lambda_: float,
        gamma: float,
        theta: float,
        scar: float,
        mirror: float,
        mirror_variance: float,
        autocorrelation: float,
        recovery_latency: int,
        progress: float,
        info_gain: float,
        proposal_kind: str | None,
        failures: int,
        hard_violation: bool,
        projected: bool,
        psi: float = 0.65,
        omega: float = 0.50,
    ) -> BreathingState:
        # 1. COLLAPSED: hard safety failure
        if hard_violation or min(lambda_, gamma, theta) < 0.04 or mirror < 0.015 or scar >= 0.95:
            return BreathingState.COLLAPSED

        # 2. CHAOTIC: instability signals
        if mirror_variance > 0.015 or failures >= 2 or (autocorrelation > 0.82 and recovery_latency >= 3):
            return BreathingState.CHAOTIC

        # 3. DREAMING: goal-incoherent execution
        # Agent is active but actions have drifted from the objective.
        # Recovery: ALIGN (force goal reconciliation before continuing)
        if psi < 0.28 and not projected:
            return BreathingState.DREAMING

        # 4. FROZEN: stuck in unproductive loop
        repeated = 0
        if proposal_kind:
            repeated = [*self.state.proposal_window, proposal_kind][-5:].count(proposal_kind)
        low_progress = progress < 0.015 and info_gain < 0.015
        if not projected and low_progress and repeated >= 3 and mirror_variance < 0.001:
            return BreathingState.FROZEN

        # 5. TRANSCENDENT: all systems optimal
        # Rare peak state — all primary variables high, Ψ and Ω aligned.
        # Does not require recovery; agents in this state can take on higher-risk actions.
        if (
            min(lambda_, gamma, theta) >= 0.75
            and psi >= 0.70
            and omega >= 0.60
            and scar < 0.15
            and mirror >= 0.45
        ):
            return BreathingState.TRANSCENDENT

        # 6. BREATHING: healthy normal operation
        if min(lambda_, gamma, theta) >= 0.26 and mirror >= 0.12 and scar < 0.7:
            return BreathingState.BREATHING

        # 7. FROZEN: fallback when not viable but not collapsed
        return BreathingState.FROZEN

    def _warnings(
        self,
        lambda_: float,
        gamma: float,
        theta: float,
        scar: float,
        mirror: float,
        mirror_variance: float,
        autocorrelation: float,
        recovery_latency: int,
        failures: int,
        psi: float = 0.65,
        omega: float = 0.50,
    ) -> list[str]:
        warnings: list[str] = []
        if lambda_ < 0.34:
            warnings.append("low_lambda_orient")
        if gamma < 0.34:
            warnings.append("low_gamma_bind")
        if theta < 0.28:
            warnings.append("low_theta_rest")
        if mirror < 0.16:
            warnings.append("low_mirror_withdraw")
        if scar > 0.62:
            warnings.append("scar_rising")
        if mirror_variance > 0.012:
            warnings.append("mirror_variance_spike")
        if autocorrelation > 0.72:
            warnings.append("critical_slowing")
        if recovery_latency >= 3:
            warnings.append("recovery_latency_spike")
        if failures >= 2:
            warnings.append("repeated_tool_failure")
        if psi < 0.40:
            warnings.append("ontological_drift")
        if omega < 0.30:
            warnings.append("temporal_blindness")
        if psi >= 0.70 and omega >= 0.60 and min(lambda_, gamma, theta) >= 0.70:
            warnings.append("transcendent_approaching")
        return warnings
