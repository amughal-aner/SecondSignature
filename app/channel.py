"""Hybrid encrypted channel (overview.md section 8).

Step 1 holds only bank key generation; seal() and open_envelope() come in step 2.
"""

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519


def generate_bank_keys():
    """The bank's long-term keys: (X25519 private key, ML-KEM-768 private key)."""
    return x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()
