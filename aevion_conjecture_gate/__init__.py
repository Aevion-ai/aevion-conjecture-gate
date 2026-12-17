"""Aevion Conjecture Gate — Deterministic Verification & Null-Result Receipt Engine."""
from .core import ConjectureGate, ReceiptSigner, verify_chain

__version__ = "0.1.0"
__all__ = ["ConjectureGate", "ReceiptSigner", "verify_chain", "__version__"]
