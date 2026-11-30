# SPEC — Offline device-credential proof verifier

This document specifies the synthetic input format, the binding semantics, and
the verdict model implemented by `proofcheck`. Everything is offline: every
signature, device number and commitment tag is synthesised locally from public
labels with HMAC-SHA256 (stdlib only, Python 3.12).

## 1. Concepts

| term | meaning |
|------|---------|
| **record** (`副本`) | a redacted copy of a credential fragment, signed by the issuer generation (`epoch`) that produced it |
| **claim** (`声明`) | an attribute (`device`, `purpose`, `tenant`, ...) on a record; either *disclosed* (plaintext) or *hidden* (commitment tag) |
| **hop** (`一跳` / edge) | a re-signing transition `src -> dst` that may **carry** (copy plaintext), **hide** (move into a commitment) or **reveal** (open a commitment) a claim |
| **replacement mapping** | a hop's `replacements` table that lets a *new* commitment tag take over an *old* one |
| **source generation** (`来源代`) | the issuer epoch in which a claim's value first originated; the same claim name may appear with several source generations |
| **binding** (`受信绑定`) | a trusted anchor: a record, the device subject it attests, the trusted source generation per claim, and the claims it authorises for disclosure |
| **disclosure** (`公开声明`) | the public claim `(claim, record)` that the proof asserts |
| **commitment tag** | a synthetic commitment; subject-bound tags are produced with `bind_subject=True`, shared tags with `bind_subject=False` |

## 2. Input format (rich)

```jsonc
{
  "name": "valid-necessary",
  "trustedEpochs": [1, 2, 3],
  "authorizedClaims": ["device", "purpose", "tenant"],
  "records": [
    {
      "id": "r0",
      "epoch": 1,
      "subject": "DEV-A",
      "claims": {
        "device":  {"sourceEpoch": 1, "value": "DEV-A"},          // disclosed
        "purpose": {"sourceEpoch": 1, "hidden": "p1"},            // hidden (opening p1)
        "tenant":  {"sourceEpoch": 1, "hidden": "acme", "shared": true} // shared tag
      }
    }
  ],
  "edges": [
    {"src": "r0", "dst": "r1", "epoch": 2,
     "carry": ["device"], "hide": ["tenant"], "reveal": [],
     "replacements": {"c_old": "c_new"}}
  ],
  "bindings": [
    {"id": "b0", "record": "r0", "subject": "DEV-A", "epoch": 1,
     "sourceEpochs": {"device": 1, "purpose": 1, "tenant": 1},
     "authorized": ["device", "purpose", "tenant"]}
  ],
  "disclosures": [{"claim": "device", "record": "r2"}],
  "revoked": {"records": [], "edges": [], "epochs": []}
}
```

A claim entry is one of:

* `{"sourceEpoch": e, "value": v}` — disclosed plaintext;
* `{"sourceEpoch": e, "hidden": opening}` — hidden commitment, tag computed
  from the record subject (add `"shared": true` to make it subject-agnostic);
* `{"sourceEpoch": e, "tag": "c_x", "opening": opening}` — explicit opaque tag.

### 2.1 Compact skeleton

The repository's original `fixture.json`
(`issuerEpochs` / `claims` / `links` / `roots`) is expanded deterministically by
`proofcheck.loader.expand_compact`: one record per node, `issuerEpochs[i]` the
record's signing generation, `roots[i]` its device subject, `links` the
carry/hide hops, and `claims[0]` disclosed on the last record.

## 3. Hop legality

For a claim `C`, a hop `src -> dst` is legal iff one of the following holds and
the signing generations are trusted:

1. **carry** — `C ∈ carry`, both ends disclose the *same* value **and** the same
   source generation (a silent value or generation swap is rejected);
2. **hide** — `C ∈ hide`, `dst` carries a tag, and either the tag is unchanged
   or `replacements[src_tag] == dst_tag` (plaintext → commitment is admitted);
3. **reveal** — `C ∈ reveal`, `src` carries a tag, `dst` discloses, and — when
   the running value is known — the disclosure matches it exactly.

A hop, record or binding whose `epoch` is not in `trustedEpochs` breaks the
chain.

## 4. Binding semantics

A disclosure is **supported** by a binding iff:

1. a legal re-signing path connects the binding's record to the disclosed
   record;
2. the claim is in `binding.authorized`;
3. the disclosed **source generation** equals `binding.sourceEpochs[claim]`;
4. for the subject-bearing `device` claim, the disclosed value equals
   `binding.subject`.

A proof is **valid** iff every disclosure is supported **and all supporting
disclosures share a common trusted binding**. This is the "every public claim
traces to the same trusted binding" rule.

### 4.1 Necessary vs ambiguous

Among *valid* proofs:

* **necessary** — exactly one common binding, exactly one supporting path per
  disclosure, and no path crosses a shared commitment tag;
* **ambiguous** — a single common binding still admits **several legal
  re-signing paths** for some disclosure (the subject is forced, but the route
  is not unique).

### 4.2 Mixing witnesses (invalid proofs)

When the proof is invalid, the verifier returns the **shortest** mixing witness:

| kind | trigger |
|------|---------|
| `unbound` | some public claim has no supporting path (field substitution, revoked artefact, untrusted generation) |
| `cross_binding` | the supporting bindings have empty intersection; the witness lists the smallest set of disclosures whose bindings conflict |
| `shared_tag` | a supporting path crosses a commitment tag that is also owned by another subject, so different device declarations can no longer be excluded |

A `shared_tag` witness makes the proof **invalid** (not merely ambiguous):
the same commitment could have been produced by two devices, so mixing is not
excluded.

## 5. Verdict object

`verify_world` returns a `TokenVerdict`:

```jsonc
{
  "name": "...",
  "valid": true,
  "classification": "necessary" | "ambiguous" | "invalid",
  "commonBinding": "b0",
  "disclosures": [ { "claim": ..., "record": ..., "status": ...,
                     "paths": [...], "bindings": [...], "subjects": [...] } ],
  "witness": { "kind": ..., "size": ..., "detail": {...} } | null,
  "errors": [ ... ]
}
```

## 6. Source certificates

`build_certificate(world, path)` emits a standalone JSON certificate carrying
the binding, the ordered hops, the signed record payloads and the trusted
generation set. `verify_certificate(cert)` re-derives every signature, re-checks
each hop's legality and the trusted-generation constraints **from scratch** — it
does not call the verifier that produced the certificate.

## 7. Benchmarks

`run_revocation_benchmark` builds a large single-subject re-signing DAG
(`branches × depth` with skip edges) and, for several partial revocations,
reports how many disclosures and supporting paths must be re-verified:

* **naive** — every path of every disclosure, once per scenario;
* **tracked** — only disclosures whose identity closure (records, hops,
  generations, binding) intersects the revoked set.
