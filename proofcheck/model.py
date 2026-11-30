"""In-memory model for the synthetic device-credential proof.

A *world* is a small synthetic universe:

  records     redacted copies of a credential fragment, each signed by the
              issuer generation (``epoch``) that produced it;
  edges       re-signing hops, declaring which claims they may carry
              transparently, which they may hide behind a commitment, which
              they may reveal, and how they re-base old commitment tags;
  bindings    trusted anchors: a record id, the device subject it attests, the
              trusted source generation per claim, and the claims it may
              authorize for disclosure;
  disclosures the public claims the proof actually asserts.

All signatures/subjects/tags are produced locally by :mod:`proofcheck.crypto`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from . import crypto


# --------------------------------------------------------------------------- #
# Leaf structures
# --------------------------------------------------------------------------- #
@dataclass
class Claim:
    """One claim as it appears on one record.

    ``value`` is present iff the claim is *disclosed* on that record.  When the
    claim is hidden it is represented by ``tag`` (a commitment) instead.  The
    ``source_epoch`` records the issuer generation in which the value first
    originated -- the same claim name can legitimately occur with several
    source generations.
    """

    source_epoch: Any
    value: Optional[str] = None
    tag: Optional[str] = None

    @property
    def disclosed(self) -> bool:
        return self.value is not None

    def canonical(self) -> dict[str, Any]:
        return {
            "sourceEpoch": str(self.source_epoch),
            "value": self.value,
            "tag": self.tag,
        }


@dataclass
class Record:
    id: str
    epoch: Any
    subject: str
    claims: dict[str, Claim] = field(default_factory=dict)
    signature: Optional[str] = None

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "epoch": str(self.epoch),
            "subject": self.subject,
            "claims": {c: cl.canonical() for c, cl in sorted(self.claims.items())},
        }

    def sign(self) -> "Record":
        self.signature = crypto.sign_record(self)
        return self


@dataclass
class Edge:
    """A re-signing hop.  ``replacements`` maps an old commitment tag to the
    tag that is allowed to take it over."""

    src: str
    dst: str
    epoch: Any
    carry: frozenset[str] = field(default_factory=frozenset)
    hide: frozenset[str] = field(default_factory=frozenset)
    reveal: frozenset[str] = field(default_factory=frozenset)
    replacements: dict[str, str] = field(default_factory=dict)
    signature: Optional[str] = None

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "epoch": str(self.epoch),
            "carry": sorted(self.carry),
            "hide": sorted(self.hide),
            "reveal": sorted(self.reveal),
            "replacements": dict(sorted(self.replacements.items())),
        }

    def sign(self) -> "Edge":
        self.signature = crypto.sign_edge(self)
        return self


@dataclass
class Binding:
    """A trusted anchor that pledges a device subject for a set of claims."""

    id: str
    record: str
    subject: str
    epoch: Any
    source_epochs: dict[str, Any] = field(default_factory=dict)
    authorized: frozenset[str] = field(default_factory=frozenset)
    signature: Optional[str] = None

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "record": self.record,
            "subject": self.subject,
            "epoch": str(self.epoch),
            "sourceEpochs": {
                c: str(e) for c, e in sorted(self.source_epochs.items())
            },
            "authorized": sorted(self.authorized),
        }

    def sign(self) -> "Binding":
        self.signature = crypto.sign_certificate(self.canonical_payload(), self.epoch)
        return self


@dataclass(frozen=True)
class Disclosure:
    claim: str
    record: str


# --------------------------------------------------------------------------- #
# World
# --------------------------------------------------------------------------- #
@dataclass
class World:
    records: dict[str, Record] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    bindings: dict[str, Binding] = field(default_factory=dict)
    disclosures: list[Disclosure] = field(default_factory=list)
    trusted_epochs: frozenset = field(default_factory=frozenset)
    authorized_claims: frozenset = field(default_factory=frozenset)
    claims: tuple[str, ...] = ()
    name: str = ""

    # -- revocation ------------------------------------------------------- #
    revoked_records: set[str] = field(default_factory=set)
    revoked_edges: set[int] = field(default_factory=set)
    revoked_epochs: set = field(default_factory=set)

    # Ground-truth values behind hidden commitments.  Only the *synthesiser*
    # (loader / scenario builder) needs these to materialise tags; the
    # auditor-side verifier never reads this map.
    truth: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)

    # -- indexes ---------------------------------------------------------- #
    _adj: Optional[dict[str, list[int]]] = field(default=None, repr=False)
    _tag_owners: Optional[dict[str, set[str]]] = field(default=None, repr=False)

    # ------------------------------------------------------------------ #
    def add_record(self, rec: Record) -> Record:
        self.records[rec.id] = rec
        self._invalidate()
        return rec

    def add_edge(self, edge: Edge) -> Edge:
        self.edges.append(edge)
        self._invalidate()
        return edge

    def add_binding(self, binding: Binding) -> Binding:
        self.bindings[binding.id] = binding
        return binding

    def add_disclosure(self, claim: str, record: str) -> Disclosure:
        d = Disclosure(claim, record)
        self.disclosures.append(d)
        return d

    def _invalidate(self) -> None:
        self._adj = None
        self._tag_owners = None

    def seal(self) -> "World":
        """Synthesise/refresh every signature from the current contents."""
        for rec in self.records.values():
            rec.sign()
        for edge in self.edges:
            edge.sign()
        for binding in self.bindings.values():
            binding.sign()
        return self

    def adjacency(self) -> dict[str, list[int]]:
        if self._adj is None:
            adj: dict[str, list[int]] = {}
            for i, e in enumerate(self.edges):
                adj.setdefault(e.src, []).append(i)
            self._adj = adj
        return self._adj

    def tag_owners(self) -> dict[str, set[str]]:
        """Map every commitment tag to the set of record subjects that use it.

        More than one subject means the tag is a *shared commitment* and cannot
        on its own pin the subject of a disclosure.
        """
        if self._tag_owners is None:
            owners: dict[str, set[str]] = {}
            for rec in self.records.values():
                for cl in rec.claims.values():
                    if cl.tag:
                        owners.setdefault(cl.tag, set()).add(rec.subject)
            self._tag_owners = owners
        return self._tag_owners

    def tags_used_by(self, record_id: str, claim: str) -> set[str]:
        rec = self.records[record_id]
        cl = rec.claims.get(claim)
        return {cl.tag} if cl is not None and cl.tag else set()

    def is_revoked_record(self, record_id: str) -> bool:
        return record_id in self.revoked_records

    def is_revoked_edge(self, index: int) -> bool:
        return index in self.revoked_edges

    def epoch_revoked(self, epoch: Any) -> bool:
        return epoch in self.revoked_epochs

    def closure_dependencies(self, path_records: Iterable[str], path_edges: Iterable[int]) -> set:
        """Return the identity set a path depends on (records, edge ids, epochs)."""
        deps: set = set()
        for r in path_records:
            deps.add(("record", r))
            rec = self.records.get(r)
            if rec is not None:
                deps.add(("epoch", rec.epoch))
        for ei in path_edges:
            deps.add(("edge", ei))
            e = self.edges[ei]
            deps.add(("epoch", e.epoch))
        return deps

    def known_epochs(self) -> set:
        return set(self.trusted_epochs)
