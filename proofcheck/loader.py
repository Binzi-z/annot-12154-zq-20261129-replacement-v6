"""Load a :class:`~proofcheck.model.World` from JSON.

Two shapes are accepted:

Rich shape (used by the example worlds and the CLI)::

    {
      "name": "...",
      "trustedEpochs": [1, 2],
      "authorizedClaims": ["device", "purpose", "tenant"],
      "records": [
        {"id": "r0", "epoch": 1, "subject": "DEV-A",
         "claims": {
            "device":  {"sourceEpoch": 1, "value": "DEV-A"},
            "purpose": {"sourceEpoch": 1, "hidden": "auth"},
            "tenant":  {"sourceEpoch": 1, "hidden": "acme", "shared": true}
         }},
        ...
      ],
      "edges": [
        {"src": "r0", "dst": "r1", "epoch": 2,
         "carry": ["device"], "hide": ["purpose"], "reveal": [],
         "replacements": {"c_old": "c_new"}}
      ],
      "bindings": [
        {"id": "b0", "record": "r1", "subject": "DEV-A", "epoch": 2,
         "sourceEpochs": {"device": 1, "purpose": 1},
         "authorized": ["device", "purpose"]}
      ],
      "disclosures": [{"claim": "device", "record": "r2"}],
      "revoked": {"records": [], "edges": [], "epochs": []}
    }

A claim entry is disclosed when it carries ``value``, and hidden when it
carries ``hidden`` (whose value is the opening used to synthesise the tag) or an
explicit ``tag``.  ``shared: true`` makes the commitment subject-agnostic, which
is how the "same tag, different subject" cases are modelled.

Compact shape is the repository's original ``fixture.json`` skeleton
(``issuerEpochs`` / ``claims`` / ``links`` / ``roots``); :func:`expand_compact`
turns it into a small, deterministic world.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import crypto
from .model import Binding, Claim, Edge, Record, World


# --------------------------------------------------------------------------- #
# Rich loader
# --------------------------------------------------------------------------- #
def _claim_from_spec(
    record_id: str, claim: str, spec: dict[str, Any], subject: str, truth: dict
) -> Claim:
    source_epoch = spec.get("sourceEpoch", spec.get("epoch"))
    if "value" in spec and spec["value"] is not None:
        truth[(record_id, claim)] = spec["value"]
        return Claim(source_epoch=source_epoch, value=spec["value"], tag=None)

    if "tag" in spec and spec["tag"] is not None:
        # Explicit opaque tag; an optional opening lets the verifier resolve it.
        opening = spec.get("opening")
        if opening is not None:
            truth[(record_id, claim)] = opening
        return Claim(source_epoch=source_epoch, value=None, tag=spec["tag"])

    if "hidden" in spec:
        opening = spec["hidden"]
        truth[(record_id, claim)] = opening
        tag = crypto.commitment_tag(
            subject,
            claim,
            opening,
            source_epoch,
            bind_subject=not spec.get("shared", False),
        )
        return Claim(source_epoch=source_epoch, value=None, tag=tag)

    raise ValueError(f"record {record_id} claim {claim!r}: empty claim spec")


def load_world(data: dict[str, Any]) -> World:
    name = data.get("name", "")
    trusted = frozenset(data.get("trustedEpochs", data.get("issuerEpochs", [])))
    authorized = frozenset(data.get("authorizedClaims", []))
    claims = tuple(data.get("claims", []))
    world = World(
        trusted_epochs=trusted,
        authorized_claims=authorized,
        claims=claims,
        name=name,
    )

    for rec_spec in data.get("records", []):
        rid = rec_spec["id"]
        subject = str(rec_spec["subject"])
        rec = Record(id=rid, epoch=rec_spec["epoch"], subject=subject)
        for claim, spec in rec_spec.get("claims", {}).items():
            rec.claims[claim] = _claim_from_spec(rid, claim, spec, subject, world.truth)
        world.add_record(rec)

    for edge_spec in data.get("edges", []):
        world.add_edge(
            Edge(
                src=edge_spec["src"],
                dst=edge_spec["dst"],
                epoch=edge_spec["epoch"],
                carry=frozenset(edge_spec.get("carry", [])),
                hide=frozenset(edge_spec.get("hide", [])),
                reveal=frozenset(edge_spec.get("reveal", [])),
                replacements=dict(edge_spec.get("replacements", {})),
            )
        )

    for b_spec in data.get("bindings", []):
        world.add_binding(
            Binding(
                id=b_spec["id"],
                record=b_spec["record"],
                subject=str(b_spec["subject"]),
                epoch=b_spec["epoch"],
                source_epochs=dict(b_spec.get("sourceEpochs", {})),
                authorized=frozenset(b_spec.get("authorized", [])),
            )
        )

    for d_spec in data.get("disclosures", []):
        world.add_disclosure(d_spec["claim"], d_spec["record"])

    revoked = data.get("revoked", {})
    world.revoked_records = set(revoked.get("records", []))
    world.revoked_edges = set(revoked.get("edges", []))
    world.revoked_epochs = set(revoked.get("epochs", []))

    if data.get("seal", True):
        world.seal()
    return world


def load_world_file(path: str | Path) -> World:
    return load_world(json.loads(Path(path).read_text(encoding="utf-8")))


# --------------------------------------------------------------------------- #
# Compact skeleton expansion
# --------------------------------------------------------------------------- #
def expand_compact(data: dict[str, Any]) -> World:
    """Expand the repository skeleton into a deterministic small world.

    Mapping used: one record per node (``0..max(links)``); ``issuerEpochs[i]``
    is the signing generation of record ``i``; ``roots[i]`` is the device
    subject of record ``i``; ``links`` are re-signing edges; ``claims`` are the
    attribute names.  The first three claims are disclosed on the first record,
    the rest are hidden behind subject-bound commitments.
    """
    links = data.get("links", [])
    epochs = data.get("issuerEpochs", [])
    roots = data.get("roots", [])
    claim_names = list(data.get("claims", []))

    node_count = 0
    if links:
        node_count = max(max(e) for e in links) + 1
    node_count = max(node_count, len(epochs), len(roots), 1)

    def epoch_of(i: int) -> Any:
        return epochs[i] if i < len(epochs) else epochs[-1] if epochs else 1

    def subject_of(i: int) -> str:
        if i < len(roots):
            return f"DEV-{roots[i]}"
        return f"DEV-{i}"

    world = World(
        trusted_epochs=frozenset(epochs) | {1, 2},
        authorized_claims=frozenset(claim_names),
        claims=tuple(claim_names),
        name="compact-fixture",
    )

    for i in range(node_count):
        rid = f"r{i}"
        subject = subject_of(i)
        rec = Record(id=rid, epoch=epoch_of(i), subject=subject)
        for j, claim in enumerate(claim_names):
            # Alternate disclosure / hidden so both representations show up.
            if j == 0:
                rec.claims[claim] = Claim(source_epoch=1, value=subject)
                world.truth[(rid, claim)] = subject
            elif j % 2 == 1:
                opening = f"{claim}-{subject}"
                rec.claims[claim] = Claim(
                    source_epoch=1,
                    value=opening,
                )
                world.truth[(rid, claim)] = opening
            else:
                opening = f"{claim}-{subject}"
                world.truth[(rid, claim)] = opening
                tag = crypto.commitment_tag(subject, claim, opening, 1)
                rec.claims[claim] = Claim(source_epoch=1, value=None, tag=tag)
        world.add_record(rec)

    for i, (src, dst) in enumerate(links):
        hop_epoch = epoch_of(dst)
        carried = [c for j, c in enumerate(claim_names) if j % 2 == 0]
        hidden = [c for j, c in enumerate(claim_names) if j % 2 == 1]
        world.add_edge(
            Edge(
                src=f"r{src}",
                dst=f"r{dst}",
                epoch=hop_epoch,
                carry=frozenset(carried),
                hide=frozenset(hidden),
                reveal=frozenset(),
            )
        )

    # Anchor every record's first disclosed claim to that record's subject.
    for i in range(node_count):
        rid = f"r{i}"
        if not claim_names:
            break
        world.add_binding(
            Binding(
                id=f"b{i}",
                record=rid,
                subject=subject_of(i),
                epoch=epoch_of(i),
                source_epochs={claim_names[0]: 1},
                authorized=frozenset([claim_names[0]]),
            )
        )

    # Assert the first claim on the last record.
    if claim_names:
        world.add_disclosure(claim_names[0], f"r{node_count - 1}")

    world.seal()
    return world
