"""Large synthetic graph + partial-revocation re-verification benchmark.

The benchmark builds a large re-signing DAG for a **single** device so that the
whole proof still traces to one trusted binding (the validity precondition).
Shape::

    r0 --carry--> hub --carry--> branch_0_0 -> ... -> branch_0_{d-1}
                             \\--> branch_1_0 -> ... -> branch_1_{d-1}
                             \\--> ...
                             \\--> branch_{b-1}_0 -> ... -> branch_{b-1}_{d-1}

Each branch also gets skip edges (``i -> i+2``) so every disclosure has several
legal re-signing paths.  One public disclosure sits at each branch leaf.  This
keeps the proof *valid* while making a single revocation local to a branch,
which is exactly what lets us contrast:

* **naive**   -- every disclosure recomputed after any revocation;
* **tracked** -- only disclosures whose identity closure (records, hops,
  generations, binding) intersects the revoked set are recomputed.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass
from typing import Any

from .model import Binding, Claim, Edge, Record, World
from .verifier import verify_world

SUBJECT = "DEV-000"
CLAIMS = ("device", "purpose", "tenant")


# --------------------------------------------------------------------------- #
# Graph construction
# --------------------------------------------------------------------------- #
def build_large_world(*, branches: int = 6, depth: int = 5) -> World:
    epochs = (1, 2, 3, 4, 5)
    w = World(trusted_epochs=frozenset(epochs),
              name=f"large-{branches}x{depth}")

    def make(rid: str, epoch: int) -> Record:
        rec = Record(rid, epoch=epoch, subject=SUBJECT)
        rec.claims["device"] = Claim(source_epoch=1, value=SUBJECT)
        rec.claims["purpose"] = Claim(source_epoch=1, value=f"purpose-{rid}")
        rec.claims["tenant"] = Claim(source_epoch=1, value="tenant-x")
        w.add_record(rec)
        return rec

    make("r0", 1)
    make("hub", 1)
    w.add_edge(Edge("r0", "hub", 1, carry=frozenset(CLAIMS)))

    leaves: list[str] = []
    for b in range(branches):
        prev = "hub"
        for i in range(depth):
            rid = f"b{b}-{i}"
            make(rid, epochs[(i + 1) % len(epochs)])
            w.add_edge(Edge(prev, rid, epochs[(i + 1) % len(epochs)],
                            carry=frozenset(CLAIMS)))
            prev = rid
        # skip edges for extra legal paths
        for i in range(depth - 2):
            w.add_edge(Edge(f"b{b}-{i}", f"b{b}-{i + 2}",
                            epochs[(i + 2) % len(epochs)],
                            carry=frozenset(CLAIMS)))
        leaves.append(prev)

    w.add_binding(Binding(
        id="b0",
        record="r0",
        subject=SUBJECT,
        epoch=1,
        source_epochs={"device": 1, "purpose": 1, "tenant": 1},
        authorized=frozenset(CLAIMS),
    ))
    for leaf in leaves:
        w.add_disclosure("device", leaf)
    return w.seal()


def _revoke_into(world: World, revoked: set) -> World:
    mutated = copy.deepcopy(world)
    for kind, val in revoked:
        if kind == "record":
            mutated.revoked_records.add(val)
        elif kind == "edge":
            mutated.revoked_edges.add(val)
        elif kind == "epoch":
            mutated.revoked_epochs.add(val)
    mutated._invalidate()
    return mutated


# --------------------------------------------------------------------------- #
# Dependency-aware re-verification
# --------------------------------------------------------------------------- #
@dataclass
class ReverifyMeasurement:
    scenario: str
    disclosures_total: int
    paths_total: int
    disclosures_reverified: int
    paths_reverified: int
    elapsed_ms: float
    valid: bool
    classification: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "disclosuresTotal": self.disclosures_total,
            "pathsTotal": self.paths_total,
            "disclosuresReverified": self.disclosures_reverified,
            "pathsReverified": self.paths_reverified,
            "elapsedMs": round(self.elapsed_ms, 3),
            "valid": self.valid,
            "classification": self.classification,
        }


def _disclosure_closures(world: World) -> tuple[dict[tuple, set], dict[tuple, int]]:
    verdict = verify_world(world)
    closures: dict[tuple, set] = {}
    counts: dict[tuple, int] = {}
    for vd in verdict.disclosures:
        key = (vd.disclosure.claim, vd.disclosure.record)
        deps: set = {("record", vd.disclosure.record)}
        for p in vd.supports:
            deps |= world.closure_dependencies(p.node_chain(),
                                               [s.edge for s in p.steps])
            deps.add(("binding", p.binding_id))
        closures[key] = deps
        counts[key] = vd.path_count
    return closures, counts


def _find_edge(world: World, src: str, dst: str) -> int:
    for i, e in enumerate(world.edges):
        if e.src == src and e.dst == dst:
            return i
    raise KeyError(f"no edge {src}->{dst}")


def run_revocation_benchmark(world: World | None = None, *, branches: int = 6,
                             depth: int = 5) -> dict[str, Any]:
    """Measure re-verification work for a series of partial revocations."""
    if world is None:
        world = build_large_world(branches=branches, depth=depth)

    base = verify_world(world)
    closures, counts = _disclosure_closures(world)
    total_disc = len(base.disclosures)
    total_paths = sum(counts.values())

    # Last spine hop of branch 0 (valid for any depth >= 2).
    last_hop = _find_edge(world, f"b0-{depth - 2}", f"b0-{depth - 1}")
    scenarios: list[tuple[str, set]] = [
        # a single internal record of one branch: local to that branch
        ("record:branch0-internal", {("record", "b0-2")}),
        # a single branch-hop: local to that branch
        ("edge:branch0-hop", {("edge", last_hop)}),
        # one signing generation touched by several branches (floor effect)
        ("epoch:3", {("epoch", 3)}),
        # one record in every branch: wide but shallow
        ("records:all-branches", {("record", f"b{b}-2") for b in range(branches)}),
    ]

    results: list[ReverifyMeasurement] = []
    for name, revoked in scenarios:
        start = time.perf_counter()
        reverified = [k for k, deps in closures.items() if deps & revoked]
        paths_rechecked = sum(counts[k] for k in reverified)
        verdict = verify_world(_revoke_into(world, revoked))
        elapsed = (time.perf_counter() - start) * 1000.0
        results.append(ReverifyMeasurement(
            scenario=name,
            disclosures_total=total_disc,
            paths_total=total_paths,
            disclosures_reverified=len(reverified),
            paths_reverified=paths_rechecked,
            elapsed_ms=elapsed,
            valid=verdict.valid,
            classification=verdict.classification,
        ))

    naive = total_paths * len(scenarios)
    tracked = sum(r.paths_reverified for r in results)
    return {
        "graph": {"branches": branches, "depth": depth,
                  "records": len(world.records), "edges": len(world.edges),
                  "bindings": len(world.bindings)},
        "baseline": {"disclosures": total_disc, "paths": total_paths,
                     "valid": base.valid,
                     "classification": base.classification},
        "scenarios": [r.as_dict() for r in results],
        "naivePathsReverified": naive,
        "trackedPathsReverified": tracked,
        "savedPaths": naive - tracked,
    }
