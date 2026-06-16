"""RansomVault-Lab — an educational cryptography toolkit.

RansomVault demonstrates how modern file encryption and the ransomware
key-exchange model work, for security education and defensive research.

* AES-256-GCM authenticated encryption
* RSA-4096 (OAEP) hybrid key wrapping — the realistic ransomware model
* scrypt password-based key derivation

It is **not** malware: originals are always kept and recovery keys are always
generated locally, so every scenario is fully reversible.
"""

from __future__ import annotations

__version__ = "1.0.0"

from . import constants, container, crypto

__all__ = ["constants", "container", "crypto", "__version__"]
