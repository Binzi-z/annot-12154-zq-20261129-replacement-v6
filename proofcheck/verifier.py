"""Re-signing path enumeration and proof verification.

Semantics (see ``SPEC.md`` for the prose version)
-------------------------------------------------
A *disclosure* is a public claim ``(claim, record)``.  A disclosure is
supported by a trusted :class:`~proofcheck.model.Binding` when a **legal
re-signing path** connects the binding's record to the disclosed record and the
claim content agrees with what the binding authorises.

A hop ``src -> dst`` is legal for ``claim`` when the edge admits the claim and
the claim's representation can be moved without contradiction:

* **carry**   -- plaintext is copied verbatim (value and source generation
  must match on both ends);
* **hide**    -- the claim becomes a commitment; an existing commitment tag
  must persist or be taken over by ``replacements``;
* **reveal**  -- a commitment tag is opened to a disclosed value.

A binding supports a disclosure only if additionally the claim is authorised,
the disclosed source generation matches the binding's field-source table, and
(for the subject-bearing ``device`` claim) the disclosed value equals the
binding's trusted subject.

Every disclosure is classified as *necessarily bound* (exactly one supporting
binding, every supporting path unique and free of shared commitment tags) or
*ambiguous* (several bindings and/or a path through a commitment tag that is
also owned by another subject).  A proof is valid iff all disclosures share a
common supporting binding; otherwise a **shortest mixing witness** is produced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from .model import Binding, Claim, Disclosure, Edge, World


# --------------------------------------------------------------------------- #
# Result structures
# --------------------------------------------------------------------------- #
@dataclass
class PathStep:
    edge: int
    src: str
    dst: str
    op: str
    tag: Optional[str] = None

    def as_dict(self) -> dict:
        return {"edge": self.edge, "src": self.src, "dst": self.dst,
                "op": self.op, "tag": self.tag}


@dataclass
class SupportPath:
    binding_id: str
    subject: str
    claim: str
    target: str
    steps: list[PathStep]
    known_value: Optional[tuple]
    tag_ambiguous: bool
    shared_tags: frozenset[str] = frozenset()

    @property
    def length(self) -> int:
        return len(self.steps)

    def node_chain(self) -> list[str]:
        if not self.steps:
            return []
        return [self.steps[0].src] + [s.dst for s in self.steps]

    def as_dict(self) -> dict:
        return {
            "binding": self.binding_id,
            "subject": self.subject,
            "claim": self.claim,
            "target": self.target,
            "steps": [s.as_dict() for s in self.steps],
            "tagAmbiguous": self.tag_ambiguous,
            "sharedTags": sorted(self.shared_tags),
        }


@dataclass
class DisclosureVerdict:
    disclosure: Disclosure
    supports: list[SupportPath] = field(default_factory=list)
    binding_ids: set[str] = field(default_factory=set)
    subjects: set[str] = field(default_factory=set)
    status: str = "unbound"          # necessary | ambiguous | unbound | unknown_epoch
    necessary_binding: Optional[str] = None
    tag_ambiguous: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def path_count(self) -> int:
        return len(self.supports)

    def as_dict(self) -> dict:
        return {
            "claim": self.disclosure.claim,
            "record": self.disclosure.record,
            "status": self.status,
            "necessaryBinding": self.necessary_binding,
            "tagAmbiguous": self.tag_ambiguous,
            "bindings": sorted(self.binding_ids),
            "subjects": sorted(self.subjects),
            "paths": [p.as_dict() for p in self.supports],
            "errors": list(self.errors),
        }


@dataclass
class MixingWitness:
    kind: str                         # unbound | cross_binding | shared_tag |
                                      # field_substitution | unknown_epoch
    size: int
    disclosures: list[dict] = field(default_factory=list)
    detail: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "size": self.size,
            "disclosures": self.disclosures,
            "detail": self.detail,
        }


@dataclass
class TokenVerdict:
    valid: bool
    name: str
    disclosures: list[DisclosureVerdict] = field(default_factory=list)
    common_binding: Optional[str] = None
    witness: Optional[MixingWitness] = None
    errors: list[str] = field(default_factory=list)
    classification: str = "necessary"   # necessary | ambiguous | invalid

    # -- convenience ----------------------------------------------------- #
    @property
    def ambiguous(self) -> bool:
        return self.classification == "ambiguous"

    def summary(self) -> dict:
        return {
            "name": self.name,
            "valid": self.valid,
            "classification": self.classification,
            "commonBinding": self.common_binding,
            "disclosures": [d.as_dict() for d in self.disclosures],
            "witness": self.witness.as_dict() if self.witness else None,
            "errors": list(self.errors),
        }


# --------------------------------------------------------------------------- #
# Low-level hop legality
# --------------------------------------------------------------------------- #
def _record_usable(world: World, rid: str) -> bool:
    return rid in world.records and not world.is_revoked_record(rid)


def rec_epoch(world: World, rid: str):
    rec = world.records.get(rid)
    return rec.epoch if rec is not None else None


def _edge_usable(world: World, idx: int) -> bool:
    return not world.is_revoked_edge(idx)


def _epoch_usable(world: World, epoch) -> bool:
    return epoch in world.trusted_epochs and not world.epoch_revoked(epoch)


def _hop_transition(
    src_cl: Claim,
    dst_cl: Claim,
    edge: Edge,
    claim: str,
    known_value: Optional[tuple],
) -> Optional[tuple]:
    """Return ``(op, new_known_value, tags)`` for a legal hop, else ``None``."""
    value_known = known_value

    # 1) carry: transparent plaintext copy
    if (
        claim in edge.carry
        and src_cl.disclosed
        and dst_cl.disclosed
        and src_cl.value == dst_cl.value
        and str(src_cl.source_epoch) == str(dst_cl.source_epoch)
    ):
        return ("carry", (dst_cl.value, dst_cl.source_epoch), ())

    # 2) hide: move into a commitment
    if claim in edge.hide and dst_cl.tag is not None:
        if src_cl.tag is not None:
            if dst_cl.tag == src_cl.tag or edge.replacements.get(src_cl.tag) == dst_cl.tag:
                tags = (src_cl.tag, dst_cl.tag)
                return ("hide", value_known, tags)
        else:
            # plaintext -> commitment; the opening is opaque to the auditor,
            # but a valid binding leaf guarantees eventual subject agreement.
            return ("hide", value_known, ())

    # 3) reveal: open a commitment to plaintext
    if claim in edge.reveal and src_cl.tag is not None and dst_cl.disclosed:
        if value_known is not None:
            ok = (
                dst_cl.value == value_known[0]
                and str(dst_cl.source_epoch) == str(value_known[1])
            )
            if not ok:
                return None
        return ("reveal", (dst_cl.value, dst_cl.source_epoch), (src_cl.tag,))

    return None


# --------------------------------------------------------------------------- #
# Path enumeration
# --------------------------------------------------------------------------- #
def enumerate_paths(
    world: World,
    binding: Binding,
    disclosure: Disclosure,
    *,
    max_paths: int = 4096,
    max_depth: Optional[int] = None,
) -> list[SupportPath]:
    """Enumerate legal re-signing paths for ``disclosure`` from ``binding``."""
    claim = disclosure.claim
    start = binding.record
    target = disclosure.record
    if not _record_usable(world, start) or not _record_usable(world, target):
        return []
    if not _epoch_usable(world, binding.epoch):
        return []
    if not _epoch_usable(world, rec_epoch(world, start)):
        return []
    if not _epoch_usable(world, rec_epoch(world, target)):
        return []
    if claim not in binding.authorized:
        return []
    rec_start = world.records[start]
    rec_target = world.records[target]
    if claim not in rec_start.claims or claim not in rec_target.claims:
        return []
    if not rec_target.claims[claim].disclosed:
        return []  # a public disclosure must be disclosed

    # source-generation authorisation
    authorised_epoch = binding.source_epochs.get(claim)
    target_cl = rec_target.claims[claim]
    if authorised_epoch is not None and str(target_cl.source_epoch) != str(authorised_epoch):
        return []
    if not _epoch_usable(world, target_cl.source_epoch):
        return []
    # device value must equal the trusted subject
    if claim == "device" and target_cl.value != binding.subject:
        return []

    start_cl = rec_start.claims[claim]
    known0 = (start_cl.value, start_cl.source_epoch) if start_cl.disclosed else None
    depth_cap = max_depth if max_depth is not None else len(world.records) + 1

    owners = world.tag_owners()
    adj = world.adjacency()
    results: list[SupportPath] = []

    def dfs(node: str, visited: frozenset[str], steps: list[PathStep],
            known_value: Optional[tuple], tags: tuple[str, ...]) -> None:
        if len(results) >= max_paths:
            return
        if node == target and steps:
            shared = frozenset(t for t in tags if len(owners.get(t, set())) > 1)
            results.append(
                SupportPath(
                    binding_id=binding.id,
                    subject=binding.subject,
                    claim=claim,
                    target=target,
                    steps=list(steps),
                    known_value=known_value,
                    tag_ambiguous=bool(shared),
                    shared_tags=shared,
                )
            )
            return
        if len(steps) >= depth_cap:
            return
        for eidx in adj.get(node, []):
            if not _edge_usable(world, eidx):
                continue
            edge = world.edges[eidx]
            nxt = edge.dst
            if nxt in visited or not _record_usable(world, nxt):
                continue
            if not _epoch_usable(world, edge.epoch):
                continue
            dst_rec = world.records[nxt]
            if claim not in dst_rec.claims:
                continue
            if not _epoch_usable(world, dst_rec.epoch):
                continue
            if not _epoch_usable(world, dst_rec.claims[claim].source_epoch):
                continue
            src_cl = world.records[node].claims[claim]
            dst_cl = dst_rec.claims[claim]
            trans = _hop_transition(src_cl, dst_cl, edge, claim, known_value)
            if trans is None:
                continue
            op, new_known, new_tags = trans
            tag = new_tags[-1] if new_tags else None
            steps.append(PathStep(eidx, node, nxt, op, tag))
            dfs(
                nxt,
                visited | {nxt},
                steps,
                new_known,
                tags + new_tags,
            )
            steps.pop()

    dfs(start, frozenset({start}), [], known0, ())
    return results


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #
def _classify_disclosure(vd: DisclosureVerdict) -> None:
    if not vd.supports:
        if vd.errors:
            vd.status = "unknown_epoch" if any("generation" in e for e in vd.errors) else "unbound"
        else:
            vd.status = "unbound"
        return
    vd.binding_ids = {p.binding_id for p in vd.supports}
    vd.subjects = {p.subject for p in vd.supports}
    vd.tag_ambiguous = any(p.tag_ambiguous for p in vd.supports)
    # uniqueness: count distinct edge sequences
    signatures = {tuple(s.edge for s in p.steps) for p in vd.supports}
    if len(vd.binding_ids) == 1 and len(signatures) == 1 and not vd.tag_ambiguous:
        vd.status = "necessary"
        vd.necessary_binding = next(iter(vd.binding_ids))
    else:
        vd.status = "ambiguous"
        if len(vd.binding_ids) == 1:
            vd.necessary_binding = next(iter(vd.binding_ids))


def _shortest_mixing_witness(
    verdicts: list[DisclosureVerdict], world: World
) -> Optional[MixingWitness]:
    """Smallest set of disclosures whose supporting bindings cannot agree."""
    # (a) a disclosure with no support at all -> trivially unexplained
    for vd in verdicts:
        if not vd.supports:
            return MixingWitness(
                kind="unbound",
                size=1,
                disclosures=[vd.as_dict()],
                detail={
                    "reason": "no trusted binding reaches this public claim",
                    "errors": vd.errors,
                },
            )

    # (b) empty intersection -> find the minimal subset, prefer shorter paths
    sets = [vd.binding_ids for vd in verdicts]
    common = set.intersection(*sets) if sets else set()
    if common:
        return None

    n = len(verdicts)
    best: Optional[tuple[int, int, list[int]]] = None
    # exhaustive over subset sizes; n is small for enumeration graphs
    for size in range(2, n + 1):
        from itertools import combinations

        for combo in combinations(range(n), size):
            inter = set.intersection(*(sets[i] for i in combo))
            if inter:
                continue
            cost = sum(
                min((p.length for p in verdicts[i].supports), default=0)
                for i in combo
            )
            key = (size, cost, list(combo))
            if best is None or key < best:
                best = key
        if best is not None:
            break
    if best is None:
        return None
    _, _, combo = best
    details = []
    conflict_subjects: set[str] = set()
    for i in combo:
        vd = verdicts[i]
        conflict_subjects |= vd.subjects
        details.append({
            "claim": vd.disclosure.claim,
            "record": vd.disclosure.record,
            "bindings": sorted(vd.binding_ids),
            "subjects": sorted(vd.subjects),
            "shortestPath": min((p.length for p in vd.supports), default=None),
        })
    return MixingWitness(
        kind="cross_binding",
        size=len(combo),
        disclosures=details,
        detail={
            "reason": "public claims resolve to different trusted bindings",
            "conflictingSubjects": sorted(conflict_subjects),
        },
    )


def _shared_tag_witness(
    verdicts: list[DisclosureVerdict], world: World
) -> Optional[MixingWitness]:
    for vd in verdicts:
        for p in vd.supports:
            if not p.tag_ambiguous:
                continue
            tag = next(iter(p.shared_tags))
            owners = sorted(world.tag_owners().get(tag, set()))
            return MixingWitness(
                kind="shared_tag",
                size=1,
                disclosures=[vd.as_dict()],
                detail={
                    "reason": "a re-signing path crosses a commitment shared by "
                              "different subjects; the subject is not forced",
                    "sharedTag": tag,
                    "owners": owners,
                    "bindingSubject": p.subject,
                    "path": p.as_dict(),
                },
            )
    return None


def verify_world(world: World, *, max_paths: int = 4096) -> TokenVerdict:
    """Verify every public disclosure of ``world`` and classify the proof."""
    verdict = TokenVerdict(valid=True, name=world.name)
    known = world.trusted_epochs

    # surface unknown signing generations up-front
    for rid, rec in world.records.items():
        if rec.epoch not in known:
            verdict.errors.append(
                f"record {rid}: unknown signing generation {rec.epoch!r}"
            )
    for idx, edge in enumerate(world.edges):
        if edge.epoch not in known:
            verdict.errors.append(
                f"hop {idx} ({edge.src}->{edge.dst}): unknown signing generation "
                f"{edge.epoch!r}"
            )

    vds: list[DisclosureVerdict] = []
    seen_unknown_epoch = False
    for disc in world.disclosures:
        vd = DisclosureVerdict(disclosure=disc)
        for binding in world.bindings.values():
            paths = enumerate_paths(world, binding, disc, max_paths=max_paths)
            vd.supports.extend(paths)
        # collect epoch reasons for unbound disclosures
        if not vd.supports:
            rec = world.records.get(disc.record)
            if rec is not None and rec.epoch not in known:
                vd.errors.append(
                    f"record {disc.record}: unknown signing generation {rec.epoch!r}"
                )
            cl = rec.claims.get(disc.claim) if rec is not None else None
            if cl is not None and cl.source_epoch not in known:
                vd.errors.append(
                    f"claim {disc.claim}@{disc.record}: unknown source generation "
                    f"{cl.source_epoch!r}"
                )
        _classify_disclosure(vd)
        if vd.status == "unknown_epoch":
            seen_unknown_epoch = True
        vds.append(vd)

    verdict.disclosures = vds

    # global validity: a single trusted binding must explain every disclosure
    if vds:
        sets = [vd.binding_ids for vd in vds if vd.supports]
        common = set.intersection(*sets) if sets and all(sets) else set()
    else:
        common = set()

    all_supported = bool(vds) and all(vd.supports for vd in vds)
    witness = _shortest_mixing_witness(vds, world) if vds else None
    if witness is None and all_supported:
        witness = _shared_tag_witness(vds, world)

    if not vds:
        verdict.valid = False
        verdict.classification = "invalid"
        verdict.errors.append("no public disclosures to verify")
    elif not all_supported or not common or witness is not None:
        # A shared-commitment witness is a *mixing* witness: different device
        # declarations can no longer be excluded, so the proof is invalid.
        verdict.valid = False
        verdict.classification = "invalid"
    else:
        verdict.valid = True
        verdict.common_binding = sorted(common)[0]
        necessary = (
            len(common) == 1
            and all(vd.status == "necessary" for vd in vds)
        )
        verdict.classification = "necessary" if necessary else "ambiguous"

    if witness is not None:
        verdict.witness = witness
    if seen_unknown_epoch:
        verdict.errors.append("one or more signing generations are unknown")
    return verdict


# --------------------------------------------------------------------------- #
# Structural checks reused by certificates
# --------------------------------------------------------------------------- #
def check_path_legal(world: World, binding: Binding, disclosure: Disclosure,
                     edge_indices: Iterable[int]) -> tuple[bool, list[str]]:
    """Re-check a specific declared path; used by certificate verification."""
    claim = disclosure.claim
    errs: list[str] = []
    if claim not in binding.authorized:
        return False, [f"binding {binding.id} does not authorise {claim}"]
    node = binding.record
    visited = {node}
    start = world.records.get(node)
    if start is None or claim not in start.claims:
        return False, [f"binding record {node} lacks claim {claim}"]
    cl0 = start.claims[claim]
    known = (cl0.value, cl0.source_epoch) if cl0.disclosed else None
    steps: list[int] = []
    for idx in edge_indices:
        if idx < 0 or idx >= len(world.edges):
            return False, [f"hop index {idx} out of range"]
        e = world.edges[idx]
        if e.src != node:
            return False, [f"hop {idx} does not start at {node}"]
        if not _epoch_usable(world, e.epoch):
            return False, [f"hop {idx}: unknown generation {e.epoch!r}"]
        nxt = e.dst
        if nxt in visited:
            return False, [f"hop {idx} revisits {nxt}"]
        rec = world.records.get(nxt)
        if rec is None or claim not in rec.claims:
            return False, [f"hop {idx} target {nxt} lacks claim {claim}"]
        if not _epoch_usable(world, rec.epoch):
            return False, [f"hop {idx} target {nxt}: unknown generation {rec.epoch!r}"]
        trans = _hop_transition(
            world.records[node].claims[claim], rec.claims[claim], e, claim, known
        )
        if trans is None:
            return False, [f"hop {idx} ({e.src}->{e.dst}) illegally moves {claim}"]
        _, known, _ = trans
        visited.add(nxt)
        node = nxt
        steps.append(idx)
    if node != disclosure.record:
        return False, [f"declared path ends at {node}, not {disclosure.record}"]
    target_cl = world.records[node].claims[claim]
    if not target_cl.disclosed:
        return False, [f"target claim {claim}@{node} is not disclosed"]
    if claim == "device" and target_cl.value != binding.subject:
        return False, [f"device value does not equal binding subject"]
    ae = binding.source_epochs.get(claim)
    if ae is not None and str(target_cl.source_epoch) != str(ae):
        return False, [f"source generation mismatch for {claim}"]
    return (not errs), errs
