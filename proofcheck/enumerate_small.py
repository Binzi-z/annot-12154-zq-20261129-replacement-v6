"""Small-graph enumeration.

The verifier must distinguish these shapes on tiny graphs:

* **field substitution** -- a plaintext hop silently swaps a claim value or the
  claim's source generation;
* **shared commitment, different subject** -- a re-signing path crosses a
  commitment tag that is also owned by another device subject;
* **unknown signing generation** -- a record / hop / binding minted by a
  generation the auditor does not trust;
* plus the clean "necessarily bound" and "unique binding, several legal paths"
  shapes.

:func:`enumerate_small` builds a controlled grid of small worlds, runs
:func:`proofcheck.verifier.verify_world` on each, and compares the verdict
against an expectation derived from the construction parameters.  A mismatch is
reported, so the enumeration is an independent regression probe.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import crypto
from .model import Binding, Claim, Edge, Record, World
from .verifier import verify_world


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _world(name: str, trusted: tuple = (1, 2, 3)) -> World:
    return World(trusted_epochs=frozenset(trusted), name=name)


def _dev(rec: Record, value: str, source_epoch: Any = 1) -> None:
    rec.claims["device"] = Claim(source_epoch=source_epoch, value=value)


def _hide(rec: Record, subject: str, opening: str, source_epoch: Any = 1,
          shared: bool = False) -> None:
    tag = crypto.commitment_tag(
        subject, "device", opening, source_epoch, bind_subject=not shared
    )
    rec.claims["device"] = Claim(source_epoch=source_epoch, value=None, tag=tag)


def _bind(world: World, rid: str, subject: str, epoch: Any = 1) -> Binding:
    b = Binding(
        id=f"b{len(world.bindings)}",
        record=rid,
        subject=subject,
        epoch=epoch,
        source_epochs={"device": 1},
        authorized=frozenset({"device"}),
    )
    world.add_binding(b)
    return b


# --------------------------------------------------------------------------- #
# Family 1: field substitution on a plaintext chain
# --------------------------------------------------------------------------- #
def build_field_substitution(*, substitute: bool) -> World:
    """r0 -(carry)-> r1 -(carry)-> r2, binding at r0, disclosure at r2.

    ``substitute`` stamps DEV-B on the middle record so the plaintext chain no
    longer agrees and the disclosure becomes unreachable.
    """
    w = _world("field-substitution")
    mid = "DEV-B" if substitute else "DEV-A"
    r0 = Record("r0", 1, "DEV-A")
    _dev(r0, "DEV-A")
    r1 = Record("r1", 2, mid)
    _dev(r1, mid)
    r2 = Record("r2", 3, "DEV-A")
    _dev(r2, "DEV-A")
    for r in (r0, r1, r2):
        w.add_record(r)
    w.add_edge(Edge("r0", "r1", 2, carry=frozenset({"device"})))
    w.add_edge(Edge("r1", "r2", 3, carry=frozenset({"device"})))
    _bind(w, "r0", "DEV-A")
    w.add_disclosure("device", "r2")
    return w.seal()


# --------------------------------------------------------------------------- #
# Family 2: shared commitment owned by two subjects
# --------------------------------------------------------------------------- #
def build_shared_commitment(*, shared: bool) -> World:
    """b_A at r0 and b_B at r1 both re-sign into a common junction r2.

    The junction holds a hidden device commitment; ``shared`` collapses the two
    openings onto one subject-agnostic tag so it no longer pins the device.
    Only the branch whose value matches the disclosure can open it, so the
    proof is necessarily bound when the tag is subject-bound and *ambiguous*
    (shared tag) when it is shared.
    """
    w = _world("shared-commitment")
    r0 = Record("r0", 1, "DEV-A")
    _dev(r0, "DEV-A")
    r1 = Record("r1", 2, "DEV-A")  # stamped A so the B path must fail the reveal
    _dev(r1, "DEV-A")
    r2 = Record("r2", 2, "DEV-A")
    _hide(r2, "DEV-A", "j", 1, shared=shared)
    r3 = Record("r3", 3, "DEV-A")
    _dev(r3, "DEV-A")
    # a foreign record that owns the same tag when ``shared`` is set
    rx = Record("rx", 1, "DEV-B")
    _hide(rx, "DEV-B", "j", 1, shared=shared)
    for r in (r0, r1, r2, r3, rx):
        w.add_record(r)
    w.add_edge(Edge("r0", "r2", 2, hide=frozenset({"device"})))
    w.add_edge(Edge("r1", "r2", 2, hide=frozenset({"device"})))
    w.add_edge(Edge("r2", "r3", 3, reveal=frozenset({"device"})))
    _bind(w, "r0", "DEV-A")
    w.add_disclosure("device", "r3")
    return w.seal()


# --------------------------------------------------------------------------- #
# Family 3: unknown signing generation
# --------------------------------------------------------------------------- #
def build_unknown_epoch(*, where: str) -> World:
    """A clean chain where one artefact is minted by an untrusted generation."""
    w = _world("unknown-epoch", trusted=(1, 2, 3))
    r0 = Record("r0", 1, "DEV-A")
    _dev(r0, "DEV-A")
    r1 = Record("r1", 2, "DEV-A")
    _dev(r1, "DEV-A")
    hop_epoch = 9 if where == "hop" else 2
    if where == "record":
        r1.epoch = 9
    w.add_record(r0)
    w.add_record(r1)
    w.add_edge(Edge("r0", "r1", hop_epoch, carry=frozenset({"device"})))
    b_epoch = 9 if where == "binding" else 1
    w.add_binding(Binding("b0", "r0", "DEV-A", b_epoch, {"device": 1},
                          frozenset({"device"})))
    w.add_disclosure("device", "r1")
    return w.seal()


# --------------------------------------------------------------------------- #
# Family 4: unique binding, several legal paths (one through a shared tag)
# --------------------------------------------------------------------------- #
def build_two_paths(*, tag_shared_with: str | None) -> World:
    """Diamond r0 -> {r1, r2} -> r3 with a single binding at r0.

    Two plaintext paths already make the subject ambiguous (same binding, two
    routes).  With ``tag_shared_with`` set, one branch also crosses a tag owned
    by another subject, which raises a concrete *shared-tag* witness.
    """
    w = _world("two-paths")
    r0 = Record("r0", 1, "DEV-A")
    _dev(r0, "DEV-A")
    r1 = Record("r1", 2, "DEV-A")
    r2 = Record("r2", 2, "DEV-A")
    r3 = Record("r3", 3, "DEV-A")
    _dev(r3, "DEV-A")
    for r in (r0, r1, r2, r3):
        w.add_record(r)
    if tag_shared_with is None:
        _dev(r1, "DEV-A")
        _dev(r2, "DEV-A")
        w.add_edge(Edge("r0", "r1", 2, carry=frozenset({"device"})))
        w.add_edge(Edge("r0", "r2", 2, carry=frozenset({"device"})))
        w.add_edge(Edge("r1", "r3", 3, carry=frozenset({"device"})))
        w.add_edge(Edge("r2", "r3", 3, carry=frozenset({"device"})))
    else:
        _hide(r1, "DEV-A", "a", 1, shared=True)
        _dev(r2, "DEV-A")
        # foreign record owning the same shared tag
        rx = Record("rx", 1, tag_shared_with)
        _hide(rx, tag_shared_with, "a", 1, shared=True)
        w.add_record(rx)
        w.add_edge(Edge("r0", "r1", 2, hide=frozenset({"device"})))
        w.add_edge(Edge("r0", "r2", 2, carry=frozenset({"device"})))
        w.add_edge(Edge("r1", "r3", 3, reveal=frozenset({"device"})))
        w.add_edge(Edge("r2", "r3", 3, carry=frozenset({"device"})))
    _bind(w, "r0", "DEV-A")
    w.add_disclosure("device", "r3")
    return w.seal()


# --------------------------------------------------------------------------- #
# Family 5: cross-binding mixing witness
# --------------------------------------------------------------------------- #
def build_cross_binding(*, converge: bool) -> World:
    """Two disconnected trusted bindings, each disclosing its own device.

    ``converge=False`` keeps them disjoint -> the proof needs two bindings, so
    the shortest mixing witness is size 2.  ``converge=True`` routes the B
    chain into the same disclosed record so a shared subject-tag is detected.
    """
    w = _world("cross-binding")
    a0 = Record("a0", 1, "DEV-A")
    _dev(a0, "DEV-A")
    a1 = Record("a1", 1, "DEV-A")
    _dev(a1, "DEV-A")
    b0 = Record("b0", 2, "DEV-B")
    _dev(b0, "DEV-B")
    b1 = Record("b1", 2, "DEV-B")
    _dev(b1, "DEV-B")
    for r in (a0, a1, b0, b1):
        w.add_record(r)
    w.add_edge(Edge("a0", "a1", 1, carry=frozenset({"device"})))
    w.add_edge(Edge("b0", "b1", 2, carry=frozenset({"device"})))
    _bind(w, "a0", "DEV-A", 1)
    _bind(w, "b0", "DEV-B", 2)
    w.add_disclosure("device", "a1")
    w.add_disclosure("device", "b1")
    return w.seal()


# --------------------------------------------------------------------------- #
# Enumeration driver
# --------------------------------------------------------------------------- #
@dataclass
class Case:
    family: str
    params: dict[str, Any]
    expected_valid: bool
    expected_class: str
    expected_witness: str | None

    def run(self) -> dict[str, Any]:
        world = _BUILDERS[self.family](**self.params)
        verdict = verify_world(world)
        witness_kind = verdict.witness.kind if verdict.witness else None
        ok = (
            verdict.valid == self.expected_valid
            and verdict.classification == self.expected_class
            and witness_kind == self.expected_witness
        )
        return {
            "family": self.family,
            "params": self.params,
            "ok": ok,
            "expected": {
                "valid": self.expected_valid,
                "class": self.expected_class,
                "witness": self.expected_witness,
            },
            "actual": {
                "valid": verdict.valid,
                "class": verdict.classification,
                "witness": witness_kind,
                "commonBinding": verdict.common_binding,
            },
        }


_BUILDERS: dict[str, Callable[..., World]] = {
    "field_substitution": build_field_substitution,
    "shared_commitment": build_shared_commitment,
    "unknown_epoch": build_unknown_epoch,
    "two_paths": build_two_paths,
    "cross_binding": build_cross_binding,
}


def _cases() -> list[Case]:
    cases: list[Case] = []
    # field substitution
    cases.append(Case("field_substitution", {"substitute": False}, True,
                      "necessary", None))
    cases.append(Case("field_substitution", {"substitute": True}, False,
                      "invalid", "unbound"))
    # shared commitment: a shared tag admits different device declarations,
    # so mixing cannot be excluded -> invalid; a subject-bound tag stays clean.
    cases.append(Case("shared_commitment", {"shared": False}, True,
                      "necessary", None))
    cases.append(Case("shared_commitment", {"shared": True}, False,
                      "invalid", "shared_tag"))
    # unknown signing generation
    for where in ("record", "hop", "binding"):
        cases.append(Case("unknown_epoch", {"where": where}, False,
                          "invalid", "unbound"))
    # two_paths: a shared tag is again a mixing witness -> invalid.
    cases.append(Case("two_paths", {"tag_shared_with": None}, True,
                      "ambiguous", None))
    cases.append(Case("two_paths", {"tag_shared_with": "DEV-B"}, False,
                      "invalid", "shared_tag"))
    # cross-binding mixing
    cases.append(Case("cross_binding", {"converge": False}, False,
                      "invalid", "cross_binding"))
    return cases


def enumerate_small() -> dict[str, Any]:
    """Run the small-graph grid; return all cases and an aggregate summary."""
    results = [case.run() for case in _cases()]
    failures = [r for r in results if not r["ok"]]
    return {
        "cases": results,
        "total": len(results),
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "failures": failures,
    }


if __name__ == "__main__":  # pragma: no cover
    import json

    print(json.dumps(enumerate_small(), indent=2, sort_keys=True))
