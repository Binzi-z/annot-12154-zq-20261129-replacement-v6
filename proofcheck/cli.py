"""Command-line entry point for the offline device-credential verifier.

Usage::

    python -m proofcheck verify    examples/valid_necessary.json
    python -m proofcheck enumerate
    python -m proofcheck bench     --chains 8 --width 6
    python -m proofcheck compact   fixture.json
    python -m proofcheck cert      examples/valid_necessary.json --claim device

All commands are fully offline; every signature, device number and tag is
synthesised locally by :mod:`proofcheck.crypto`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .bench_large import run_revocation_benchmark
from .certificates import certificate_for_disclosure, verify_certificate
from .enumerate_small import enumerate_small
from .loader import expand_compact, load_world_file
from .verifier import verify_world


def _dump(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False))


def _cmd_verify(args: argparse.Namespace) -> int:
    world = load_world_file(args.input)
    verdict = verify_world(world)
    _dump(verdict.summary())
    return 0 if verdict.valid else 1


def _cmd_enumerate(args: argparse.Namespace) -> int:
    result = enumerate_small()
    _dump(result)
    return 0 if result["failed"] == 0 else 1


def _cmd_bench(args: argparse.Namespace) -> int:
    result = run_revocation_benchmark(branches=args.branches, depth=args.depth)
    _dump(result)
    return 0


def _cmd_compact(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    world = expand_compact(data)
    verdict = verify_world(world)
    _dump(verdict.summary())
    return 0 if verdict.valid else 1


def _cmd_cert(args: argparse.Namespace) -> int:
    world = load_world_file(args.input)
    cert = certificate_for_disclosure(world, args.claim, args.record)
    if cert is None:
        print(f"no supporting path for {args.claim}@{args.record}", file=sys.stderr)
        return 1
    ok, errs = verify_certificate(cert)
    _dump({"certificate": cert, "independentVerification": {
        "ok": ok, "errors": errs}})
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m proofcheck",
        description="Offline synthetic device-credential proof verifier",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="verify a rich world JSON file")
    p_verify.add_argument("input")
    p_verify.set_defaults(func=_cmd_verify)

    p_enum = sub.add_parser("enumerate", help="run the small-graph enumeration")
    p_enum.set_defaults(func=_cmd_enumerate)

    p_bench = sub.add_parser("bench", help="run the large-graph revocation benchmark")
    p_bench.add_argument("--branches", type=int, default=6)
    p_bench.add_argument("--depth", type=int, default=5)
    p_bench.set_defaults(func=_cmd_bench)

    p_compact = sub.add_parser("compact", help="expand and verify the compact skeleton")
    p_compact.add_argument("input")
    p_compact.set_defaults(func=_cmd_compact)

    p_cert = sub.add_parser("cert", help="emit an independently verifiable certificate")
    p_cert.add_argument("input")
    p_cert.add_argument("--claim", required=True)
    p_cert.add_argument("--record", required=True)
    p_cert.set_defaults(func=_cmd_cert)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
