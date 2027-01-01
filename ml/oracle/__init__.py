"""Offline Pure-Python 3.12 Reference Oracle for Kairem Gateway (ADR-002, ADR-004, ADR-012, I-19).

Pure Python 3.12 stdlib only; zero external dependencies and zero network calls (I-12).
"""

from __future__ import annotations

from ml.oracle.ir_oracle import run_parity_ir
from ml.oracle.router_oracle import run_parity_errors, run_parity_router
from ml.oracle.stream_oracle import run_parity_stream

__all__ = [
    "run_parity_errors",
    "run_parity_ir",
    "run_parity_router",
    "run_parity_stream",
]
