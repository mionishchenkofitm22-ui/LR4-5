from __future__ import annotations

# PBKDF2 parameters
PBKDF2_ITERATIONS_DEFAULT = 200_000
PBKDF2_KEY_LEN = 32  # AES-256

# Key lifecycle policy (soft limits for the lab)
MAX_USES_DEFAULT = 500  # recommend rotation after this many encrypt/decrypt operations
ROTATE_AFTER_DAYS_DEFAULT = 30

# AES parameters
GCM_NONCE_LEN = 12
CBC_IV_LEN = 16
HMAC_LEN = 32  # SHA-256 output size
