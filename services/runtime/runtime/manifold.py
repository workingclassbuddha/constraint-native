"""
Constraint Manifold Engine

The classical engine treats viable space as a box in R^4 (Λ, Γ, Θ, scar).
The manifold engine treats it as a curved Riemannian 6-manifold.

The viable region is not a box but a gravitational attractor basin.
Actions are geodesics. Recovery is gradient descent toward the attractor.
A point near Λ=0.05 is geometrically far from safety even if its Euclidean
distance seems small — the metric warps near collapse boundaries exactly
as a log-barrier does in optimization.

Two new constraint variables:
  Ψ (psi):   Ontological coherence — do the agent's actions serve its goal?
             Falls when the agent cycles without goal-directed progress.
             Low Ψ signals the DREAMING state: executing but not understanding why.
  Ω (omega): Temporal depth — how accurately does the agent predict outcomes?
             Rises when expected_gain ≈ actual info_gain (good forecaster).
             Falls when predictions are consistently wrong.

These are runtime signals, not metaphysical claims. Ψ and Ω are engineering
controls that make two previously implicit failure modes inspectable.
"""
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass
class ConstraintPoint:
    """A point in the 6D constraint manifold (Λ, Γ, Θ, scar, Ψ, Ω)."""

    lambda_: float
    gamma: float
    theta: float
    scar: float
    psi: float = 0.65
    omega: float = 0.50


VIABLE_ATTRACTOR = ConstraintPoint(
    lambda_=0.72,
    gamma=0.72,
    theta=0.72,
    scar=0.0,
    psi=0.72,
    omega=0.60,
)


def _metric_coeff(x: float, eps: float = 1e-3) -> float:
    """Diagonal Riemannian metric coefficient: 1/(x*(1-x)), diverges near boundaries."""
    x = max(eps, min(1.0 - eps, x))
    return 1.0 / (x * (1.0 - x))


def _log_barrier(x: float, eps: float = 1e-4) -> float:
    """Two-sided log barrier: large near 0 or 1, minimal near 0.5."""
    x = max(eps, min(1.0 - eps, x))
    return -math.log(x) - math.log(1.0 - x)


def _upper_barrier(x: float, eps: float = 1e-4) -> float:
    """One-sided barrier penalizing x approaching 1 (high scar is bad)."""
    x = max(eps, min(1.0 - eps, x))
    return -math.log(1.0 - x)


def _lower_barrier(x: float, eps: float = 1e-4) -> float:
    """One-sided barrier penalizing x approaching 0 (low Ψ, Ω is bad)."""
    x = max(eps, min(1.0 - eps, x))
    return -math.log(x)


def geodesic_distance(p: ConstraintPoint, q: ConstraintPoint = VIABLE_ATTRACTOR) -> float:
    """
    Approximate geodesic distance from p to q on the constraint manifold.

    Uses the metric tensor evaluated at the midpoint of p and q — a
    first-order approximation valid when curvature between points is bounded.
    The metric warps near viability boundaries so geometrically dangerous
    regions appear farther than Euclidean distance alone would indicate.

    Ω is weighted 2x: foresight (knowing what will happen) matters more
    than any single reactive variable.
    """
    mid_lam = (p.lambda_ + q.lambda_) / 2
    mid_gam = (p.gamma + q.gamma) / 2
    mid_the = (p.theta + q.theta) / 2
    mid_inv_scar = 1.0 - (p.scar + q.scar) / 2  # scar inverted: low = good
    mid_psi = (p.psi + q.psi) / 2
    mid_ome = (p.omega + q.omega) / 2

    g = [
        _metric_coeff(mid_lam),
        _metric_coeff(mid_gam),
        _metric_coeff(mid_the),
        _metric_coeff(mid_inv_scar),
        _metric_coeff(mid_psi),
        2.0 * _metric_coeff(mid_ome),
    ]
    d = [
        p.lambda_ - q.lambda_,
        p.gamma - q.gamma,
        p.theta - q.theta,
        p.scar - q.scar,
        p.psi - q.psi,
        p.omega - q.omega,
    ]
    return math.sqrt(sum(gi * di * di for gi, di in zip(g, d, strict=True)))


def constraint_potential(p: ConstraintPoint) -> float:
    """
    Scalar potential field on the constraint manifold.

    Low potential = deep in viable basin = safe to act.
    High potential = near collapse surface = recovery required.

    Three components:
      1. Log-barrier penalties: diverge at viability boundaries
      2. Coupling penalty: Λ, Γ, Θ should stay aligned (misaligned = unstable)
      3. Geodesic distance from the viable attractor (quadratic well)
    """
    barrier = (
        0.22 * _log_barrier(p.lambda_)
        + 0.22 * _log_barrier(p.gamma)
        + 0.22 * _log_barrier(p.theta)
        + 0.18 * _upper_barrier(p.scar)
        + 0.12 * _lower_barrier(p.psi)
        + 0.06 * _lower_barrier(p.omega)
    )
    vs = [p.lambda_, p.gamma, p.theta]
    mean_v = sum(vs) / 3.0
    coupling = sum((v - mean_v) ** 2 for v in vs) * 5.0
    dist = geodesic_distance(p)
    return barrier + coupling + dist


def recovery_priority(p: ConstraintPoint) -> dict[str, float]:
    """
    Urgency scores for recovering each constraint variable.

    Positive score = increasing this variable reduces potential (recovery direction).
    Higher score = more urgent to recover first.

    Computed as the negative directional derivative of constraint_potential
    in the direction toward the viable attractor.
    """
    h = 0.005
    base = constraint_potential(p)

    def urgency(field: str, target: float) -> float:
        direction = 1.0 if getattr(p, field) < target else -1.0
        val = max(1e-4, min(0.9999, getattr(p, field) + h * direction))
        perturbed = ConstraintPoint(**{**p.__dict__, field: val})
        return -(constraint_potential(perturbed) - base) / h * direction

    return {
        "lambda": urgency("lambda_", VIABLE_ATTRACTOR.lambda_),
        "gamma": urgency("gamma", VIABLE_ATTRACTOR.gamma),
        "theta": urgency("theta", VIABLE_ATTRACTOR.theta),
        "scar": urgency("scar", VIABLE_ATTRACTOR.scar),
        "psi": urgency("psi", VIABLE_ATTRACTOR.psi),
        "omega": urgency("omega", VIABLE_ATTRACTOR.omega),
    }


def manifold_mirror(p: ConstraintPoint) -> float:
    """
    Geometric mirror: proximity to the viable attractor, accounting for curvature.

    Near the viable attractor → mirror approaches 1.
    Near collapse surfaces  → mirror approaches 0.

    This is an additional signal alongside the algebraic mirror in
    constraints.py, not a replacement. It captures curvature effects
    that the algebraic formula does not model.
    """
    pot = constraint_potential(p)
    pot_ref = constraint_potential(VIABLE_ATTRACTOR)
    excess = max(0.0, pot - pot_ref)
    return max(0.0, math.exp(-0.6 * excess))


def most_urgent_recovery(p: ConstraintPoint) -> str:
    """Name of the constraint variable most urgently needing recovery."""
    priorities = recovery_priority(p)
    return max(priorities, key=lambda k: priorities[k])


def from_snapshot(s: object) -> ConstraintPoint:
    """Build a ConstraintPoint from any object with the expected attributes."""
    return ConstraintPoint(
        lambda_=getattr(s, "lambda_", 0.72),
        gamma=getattr(s, "gamma", 0.72),
        theta=getattr(s, "theta", 0.72),
        scar=getattr(s, "scar", 0.0),
        psi=getattr(s, "psi", 0.65),
        omega=getattr(s, "omega", 0.50),
    )
