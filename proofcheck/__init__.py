"""Offline, stdlib-only verifier for redacted device-credential proofs.

The package synthesises every cryptographic artefact locally (HMAC-SHA256
based signatures, device numbers and commitment tags).  It never touches the
network, a real certificate or a real credential.
"""

from .model import Record, Edge, World
from .loader import load_world, load_world_file, expand_compact
from .verifier import verify_world, TokenVerdict
from .certificates import build_certificate, verify_certificate
from .enumerate_small import enumerate_small
from .bench_large import build_large_world, run_revocation_benchmark

__all__ = [
    "Record",
    "Edge",
    "World",
    "load_world",
    "load_world_file",
    "expand_compact",
    "verify_world",
    "TokenVerdict",
    "build_certificate",
    "verify_certificate",
    "enumerate_small",
    "build_large_world",
    "run_revocation_benchmark",
]

__version__ = "1.0.0"
