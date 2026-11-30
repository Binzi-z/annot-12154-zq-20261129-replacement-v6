"""Independently verifiable source certificates.

A certificate is a small, self-contained JSON object that an auditor can check
without trusting the verifier that produced it.  It carries the binding, the
declared hop chain and the signed record payloads; :func:`verify_certificate`
re-checks every signature, every hop's legality and the trusted-generation
constraints from scratch.
"""

from __future__ import annotations

from typing import Any, Optional

from . import crypto
from .model import Binding, Claim, Edge, Record, World
from .verifier import SupportPath, check_path_legal, verify_world


def _record_view(rec: Record) -> dict[str, Any]:
    return {
        "id": rec.id,
        "epoch": rec.epoch,
        "subject": rec.subject,
        "claims": {c: cl.canonical() for c, cl in sorted(rec.claims.items())},
        "signature": rec.signature,
    }


def _edge_view(idx: int, edge: Edge) -> dict[str, Any]:
    return {
        "index": idx,
        "src": edge.src,
        "dst": edge.dst,
        "epoch": edge.epoch,
        "carry": sorted(edge.carry),
        "hide": sorted(edge.hide),
        "reveal": sorted(edge.reveal),
        "replacements": dict(sorted(edge.replacements.items())),
        "signature": edge.signature,
    }


def _binding_view(binding: Binding) -> dict[str, Any]:
    return {
        "id": binding.id,
        "record": binding.record,
        "subject": binding.subject,
        "epoch": binding.epoch,
        "sourceEpochs": {c: e for c, e in sorted(binding.source_epochs.items())},
        "authorized": sorted(binding.authorized),
        "signature": binding.signature,
    }


def build_certificate(
    world: World, path: SupportPath
) -> dict[str, Any]:
    """Materialise a standalone certificate for one supporting path."""
    binding = world.bindings[path.binding_id]
    rec_ids: list[str] = []
    if path.steps:
        rec_ids.append(path.steps[0].src)
        rec_ids.extend(s.dst for s in path.steps)
    else:
        rec_ids.append(binding.record)
    body = {
        "binding": _binding_view(binding),
        "claim": path.claim,
        "target": path.target,
        "subject": path.subject,
        "hops": [_edge_view(s.edge, world.edges[s.edge]) for s in path.steps],
        "records": [_record_view(world.records[r]) for r in rec_ids],
        "trustedEpochs": sorted(world.trusted_epochs),
    }
    body["signature"] = crypto.sign_certificate(
        _certificate_digest_payload(body), binding.epoch
    )
    return body


def _certificate_digest_payload(body: dict[str, Any]) -> dict[str, Any]:
    return {
        "binding": body["binding"]["id"],
        "claim": body["claim"],
        "target": body["target"],
        "hops": [h["signature"] for h in body["hops"]],
        "records": [r["signature"] for r in body["records"]],
    }


def verify_certificate(cert: dict[str, Any]) -> tuple[bool, list[str]]:
    """Re-verify a certificate without trusting the producing process."""
    errs: list[str] = []

    def _claim(canon: dict) -> Claim:
        return Claim(
            source_epoch=canon["sourceEpoch"],
            value=canon.get("value"),
            tag=canon.get("tag"),
        )

    def _record(view: dict) -> Record:
        rec = Record(
            id=view["id"],
            epoch=view["epoch"],
            subject=view["subject"],
            claims={c: _claim(v) for c, v in view.get("claims", {}).items()},
        )
        rec.signature = view.get("signature")
        return rec

    records: dict[str, Record] = {}
    for view in cert.get("records", []):
        rec = _record(view)
        records[rec.id] = rec
        if crypto.sign_record(rec) != rec.signature:
            errs.append(f"record {rec.id}: bad signature")

    hops: dict[int, Edge] = {}
    for view in cert.get("hops", []):
        edge = Edge(
            src=view["src"],
            dst=view["dst"],
            epoch=view["epoch"],
            carry=frozenset(view.get("carry", [])),
            hide=frozenset(view.get("hide", [])),
            reveal=frozenset(view.get("reveal", [])),
            replacements=dict(view.get("replacements", {})),
        )
        edge.signature = view.get("signature")
        hops[int(view["index"])] = edge
        if crypto.sign_edge(edge) != edge.signature:
            errs.append(f"hop {view['index']}: bad signature")

    bview = cert.get("binding", {})
    binding = Binding(
        id=bview.get("id", ""),
        record=bview.get("record", ""),
        subject=bview.get("subject", ""),
        epoch=bview.get("epoch"),
        source_epochs=dict(bview.get("sourceEpochs", {})),
        authorized=frozenset(bview.get("authorized", [])),
    )
    binding.signature = bview.get("signature")
    if crypto.sign_certificate(binding.canonical_payload(), binding.epoch) != binding.signature:
        errs.append(f"binding {binding.id}: bad signature")

    if crypto.sign_certificate(_certificate_digest_payload(cert), binding.epoch) != cert.get("signature"):
        errs.append("certificate digest: bad signature")

    trusted = set(cert.get("trustedEpochs", []))
    if binding.epoch not in trusted:
        errs.append(f"binding generation {binding.epoch!r} is not trusted")
    for hidx, edge in hops.items():
        if edge.epoch not in trusted:
            errs.append(f"hop {hidx}: untrusted generation {edge.epoch!r}")
    for rec in records.values():
        if rec.epoch not in trusted:
            errs.append(f"record {rec.id}: untrusted generation {rec.epoch!r}")

    # rebuild a tiny world and re-check the declared path end-to-end
    mini = World(trusted_epochs=frozenset(trusted))
    for rec in records.values():
        mini.add_record(rec)
    for hidx in sorted(hops):
        mini.edges.append(hops[hidx])
    mini.bindings[binding.id] = binding

    claim = cert.get("claim")
    target = cert.get("target")
    if claim is None or target is None:
        errs.append("certificate missing claim/target")
    else:
        from .model import Disclosure

        disc = Disclosure(claim, target)
        ordered = [h["index"] for h in cert.get("hops", [])]
        ok, path_errs = check_path_legal(mini, binding, disc, ordered)
        if not ok:
            errs.extend(path_errs)
        else:
            node = binding.record
            for h in ordered:
                node = mini.edges[h].dst
            if node != target:
                errs.append("path does not end at target")
            if claim == "device":
                val = mini.records[target].claims[claim].value
                if val != binding.subject:
                    errs.append("device value differs from binding subject")

    return (not errs), errs


def certificate_for_disclosure(
    world: World, claim: str, record: str
) -> Optional[dict[str, Any]]:
    """Build a certificate for the shortest supporting path of a disclosure."""
    verdict = verify_world(world)
    for vd in verdict.disclosures:
        if vd.disclosure.claim == claim and vd.disclosure.record == record:
            if not vd.supports:
                return None
            best = min(vd.supports, key=lambda p: (p.tag_ambiguous, p.length))
            return build_certificate(world, best)
    return None
