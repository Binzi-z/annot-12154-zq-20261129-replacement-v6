"""Deterministic, offline synthesis of every cryptographic artefact.

Nothing here uses a real certificate, key or device credential.  All values are
derived from public labels with HMAC-SHA256 so that the same input world always
yields the same device numbers, commitment tags and signatures.  That is what
lets an auditor *recompute* the artefacts locally instead of trusting them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

_PREFIX = b"proofcheck-v1::"


def canonical(obj: Any) -> bytes:
    """Stable JSON encoding used as the signed/committed byte string."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _master(label: str) -> bytes:
    return hashlib.sha256(_PREFIX + label.encode("utf-8")).digest()


def epoch_key(epoch: Any) -> bytes:
    """Synthetic signing key bound to an issuance/signing generation."""
    return _master("epoch:" + str(epoch))


def device_number(seed: Any, groups: int = 4, width: int = 4) -> str:
    """Synthesise a de-identified device serial from a public seed."""
    digest = hashlib.sha256(_PREFIX + b"device:" + str(seed).encode("utf-8")).hexdigest()
    return "-".join(digest[i * width : (i + 1) * width].upper() for i in range(groups))


def commitment_tag(
    subject: Any,
    field: str,
    value: str,
    source_epoch: Any,
    *,
    width: int = 16,
    bind_subject: bool = True,
) -> str:
    """Synthesise a commitment tag.

    When ``bind_subject`` is true the tag commits to the device number as well
    as the field/value/generation, so equal tags imply an equal subject.  When
    false only the content is committed (used by the compact fixture to model a
    deliberately *shared* commitment across subjects).
    """
    payload = {"f": field, "v": value, "e": str(source_epoch)}
    if bind_subject:
        payload["s"] = str(subject)
    digest = hmac.new(_master("commit"), canonical(payload), hashlib.sha256).hexdigest()
    return "c_" + digest[:width]


def _sign(kind: str, epoch: Any, payload: Any, width: int = 32) -> str:
    message = canonical({"kind": kind, "payload": payload})
    digest = hmac.new(epoch_key(epoch), message, hashlib.sha256).hexdigest()
    return "sig_" + digest[:width]


def sign_record(rec) -> str:
    return _sign("record", rec.epoch, rec.canonical_payload())


def sign_edge(edge) -> str:
    return _sign("hop", edge.epoch, edge.canonical_payload())


def sign_certificate(payload: Any, epoch: Any) -> str:
    return _sign("cert", epoch, payload)


def verify_certificate_signature(payload: Any, epoch: Any, signature: str) -> bool:
    return hmac.compare_digest(sign_certificate(payload, epoch), signature)
