"""
AES-256-GCM envelope encryption for file storage.

Two modes:

1. STANDARD (files < 100MB):
   - Single AES-256-GCM pass over the full plaintext
   - dek_wrapped format: base64(nonce[12] + dek[32])

2. CHUNKED (files >= 100MB, up to multi-GB):
   - File split into CHUNK_SIZE (4MB) chunks
   - Each chunk encrypted with AES-256-GCM using the same DEK but a unique nonce
   - Stored as: [4-byte chunk_count][chunk0_len(4)][nonce(12)][ciphertext+tag][chunk1...]
   - dek_wrapped format: base64("CHUNKED:" + dek[32])
   - SHA-256 computed over the full plaintext for integrity

Download flow (both modes):
  1. Fetch ciphertext from MinIO
  2. Read dek_wrapped from DB → detect mode
  3. Decrypt (standard or chunked)
  4. Verify SHA-256 of plaintext matches stored digest
  5. Stream plaintext bytes to client

NOTE: In production the DEK would be wrapped with a KEK stored in an HSM/KMS.
"""

import base64
import os
import struct
from typing import Iterator, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-untyped]

# Chunk size for large file encryption (4 MB)
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB
CHUNKED_MARKER = b"CHUNKED:"


def generate_dek() -> bytes:
    """Generate a random 256-bit Data Encryption Key."""
    return os.urandom(32)


# ── Standard encryption (small files) ────────────────────────────────────────

def encrypt(plaintext: bytes, dek: bytes) -> Tuple[bytes, bytes]:
    """
    Encrypt plaintext with AES-256-GCM (single pass).
    Returns (ciphertext_with_tag, nonce).
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(dek)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return ciphertext, nonce


def decrypt(ciphertext: bytes, dek: bytes, nonce: bytes) -> bytes:
    """Decrypt AES-256-GCM ciphertext (single pass)."""
    aesgcm = AESGCM(dek)
    return aesgcm.decrypt(nonce, ciphertext, None)


# ── Chunked encryption (large files) ─────────────────────────────────────────

def encrypt_chunked(plaintext: bytes, dek: bytes) -> bytes:
    """
    Encrypt large plaintext in 4MB chunks.
    Each chunk: nonce(12) + ciphertext+tag
    Wire format: chunk_count(4) + [chunk_len(4) + nonce(12) + ciphertext+tag] * N
    """
    aesgcm = AESGCM(dek)
    chunks = []
    for i in range(0, len(plaintext), CHUNK_SIZE):
        chunk = plaintext[i:i + CHUNK_SIZE]
        nonce = os.urandom(12)
        ct = aesgcm.encrypt(nonce, chunk, None)
        # Pack: nonce + ciphertext
        packed = nonce + ct
        chunks.append(packed)

    # Wire format: 4-byte chunk count + (4-byte chunk_len + chunk_data) * N
    header = struct.pack(">I", len(chunks))
    body = b"".join(struct.pack(">I", len(c)) + c for c in chunks)
    return header + body


def decrypt_chunked(ciphertext: bytes, dek: bytes) -> bytes:
    """Decrypt chunked AES-256-GCM ciphertext."""
    aesgcm = AESGCM(dek)
    offset = 0

    chunk_count = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
    offset += 4

    plaintext_parts = []
    for _ in range(chunk_count):
        chunk_len = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
        offset += 4
        chunk_data = ciphertext[offset:offset + chunk_len]
        offset += chunk_len

        nonce = chunk_data[:12]
        ct = chunk_data[12:]
        plaintext_parts.append(aesgcm.decrypt(nonce, ct, None))

    return b"".join(plaintext_parts)


def encrypt_stream(data: bytes, dek: bytes) -> Tuple[bytes, bool]:
    """
    Auto-select encryption mode based on file size.
    Returns (ciphertext, is_chunked).
    Files >= CHUNK_SIZE use chunked mode.
    """
    if len(data) >= CHUNK_SIZE:
        return encrypt_chunked(data, dek), True
    else:
        ct, nonce = encrypt(data, dek)
        # Prepend nonce so decrypt_stream can handle both modes uniformly
        return nonce + ct, False


def decrypt_stream(ciphertext: bytes, dek: bytes, is_chunked: bool) -> bytes:
    """Decrypt using the appropriate mode."""
    if is_chunked:
        return decrypt_chunked(ciphertext, dek)
    else:
        nonce = ciphertext[:12]
        ct = ciphertext[12:]
        return decrypt(ct, dek, nonce)


# ── DEK blob packing ──────────────────────────────────────────────────────────

def pack_dek_blob(dek: bytes, nonce: bytes) -> str:
    """
    Pack DEK + nonce for standard (small file) encryption.
    Format: base64(nonce[12] + dek[32])
    """
    return base64.b64encode(nonce + dek).decode()


def pack_dek_blob_chunked(dek: bytes) -> str:
    """
    Pack DEK for chunked (large file) encryption.
    Format: base64("CHUNKED:" + dek[32])
    """
    return base64.b64encode(CHUNKED_MARKER + dek).decode()


def unpack_dek_blob(blob: str) -> Tuple[bytes, bytes, bool]:
    """
    Unpack DEK blob from DB.
    Returns (dek, nonce_or_empty, is_chunked).
    """
    raw = base64.b64decode(blob)
    if raw[:len(CHUNKED_MARKER)] == CHUNKED_MARKER:
        dek = raw[len(CHUNKED_MARKER):]
        return dek, b"", True
    else:
        nonce = raw[:12]
        dek = raw[12:]
        return dek, nonce, False
