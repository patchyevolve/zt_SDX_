"""
AES-256-GCM envelope encryption for file storage.

Two modes:

1. STANDARD (files < 100MB):
   - Single AES-256-GCM pass over the full plaintext
   - dek_wrapped format (new): base64("KEK:" + kek_nonce[12] + AESGCM(KEK, nonce[12] + dek[32]))
   - dek_wrapped format (legacy): base64(nonce[12] + dek[32])

2. CHUNKED (files >= 100MB, up to multi-GB):
   - File split into CHUNK_SIZE (4MB) chunks
   - Each chunk encrypted with AES-256-GCM using the same DEK but a unique nonce
   - Stored as: [4-byte chunk_count][chunk0_len(4)][nonce(12)][ciphertext+tag][chunk1...]
   - dek_wrapped format (new): base64("KEK:" + kek_nonce[12] + AESGCM(KEK, "CHUNKED:" + dek[32]))
   - dek_wrapped format (legacy): base64("CHUNKED:" + dek[32])

Download flow (both modes):
  1. Fetch ciphertext from MinIO
  2. Read dek_wrapped from DB → detect mode
  3. Unwrap DEK with KEK (if KEK-wrapped) or extract directly (legacy)
  4. Decrypt (standard or chunked)
  5. Verify SHA-256 of plaintext matches stored digest
  6. Stream plaintext bytes to client

The KEK (Key Encryption Key) is provided via the FILE_KEK environment variable
(64 hex chars = 32 bytes = AES-256). If FILE_KEK is not set, new file encryption
will fail — existing legacy files can still be decrypted.
"""

import base64
import os
import struct
from typing import Iterator, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-untyped]

# Chunk size for large file encryption (4 MB)
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB
CHUNKED_MARKER = b"CHUNKED:"
KEK_MARKER = b"KEK:"


def generate_dek() -> bytes:
    """Generate a random 256-bit Data Encryption Key."""
    return os.urandom(32)


# ── KEK (Key Encryption Key) management ──────────────────────────────────────

def _get_kek() -> bytes:
    """Load the KEK from environment. Raises if not configured."""
    import os
    kek_hex = os.getenv("FILE_KEK")
    if not kek_hex:
        raise RuntimeError(
            "FILE_KEK not configured. Set FILE_KEK (64 hex chars for AES-256) "
            "in environment before encrypting new files."
        )
    return bytes.fromhex(kek_hex)


def _kek_wrap(plaintext_blob: bytes) -> bytes:
    """Wrap a DEK blob with AES-256-GCM under the KEK.
    Returns: b"KEK:" + nonce[12] + ciphertext+tag
    """
    kek = _get_kek()
    nonce = os.urandom(12)
    aesgcm = AESGCM(kek)
    ciphertext = aesgcm.encrypt(nonce, plaintext_blob, None)
    return KEK_MARKER + nonce + ciphertext


def _kek_unwrap(wrapped: bytes) -> bytes:
    """Unwrap a KEK-wrapped DEK blob.
    Input starts with b"KEK:", remaining bytes are nonce[12] + ciphertext+tag.
    """
    kek = _get_kek()
    nonce = wrapped[4:16]
    ciphertext = wrapped[16:]
    aesgcm = AESGCM(kek)
    return aesgcm.decrypt(nonce, ciphertext, None)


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


def decrypt_chunked_generator(ciphertext: bytes, dek: bytes):
    """Yield decrypted chunks one at a time from chunked ciphertext.

    Never holds the full plaintext in memory — each chunk is decrypted and
    yielded immediately.  The caller (e.g. StreamingResponse) sends each
    chunk to the client as it arrives.
    """
    aesgcm = AESGCM(dek)
    offset = 0

    chunk_count = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
    offset += 4

    for _ in range(chunk_count):
        chunk_len = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
        offset += 4
        chunk_data = ciphertext[offset:offset + chunk_len]
        offset += chunk_len

        nonce = chunk_data[:12]
        ct = chunk_data[12:]
        yield aesgcm.decrypt(nonce, ct, None)


# ── DEK blob packing ──────────────────────────────────────────────────────────

def pack_dek_blob(dek: bytes, nonce: bytes) -> str:
    """
    Pack DEK + nonce for standard (small file) encryption.
    New format: base64("KEK:" + kek_nonce[12] + AESGCM(KEK, nonce[12] + dek[32]))
    """
    plaintext = nonce + dek
    wrapped = _kek_wrap(plaintext)
    return base64.b64encode(wrapped).decode()


def pack_dek_blob_chunked(dek: bytes) -> str:
    """
    Pack DEK for chunked (large file) encryption.
    New format: base64("KEK:" + kek_nonce[12] + AESGCM(KEK, "CHUNKED:" + dek[32]))
    """
    plaintext = CHUNKED_MARKER + dek
    wrapped = _kek_wrap(plaintext)
    return base64.b64encode(wrapped).decode()


def unpack_dek_blob(blob: str) -> Tuple[bytes, bytes, bool]:
    """
    Unpack DEK blob from DB.
    Handles both KEK-wrapped (new) and legacy (plaintext) blobs.
    Returns (dek, nonce_or_empty, is_chunked).
    """
    raw = base64.b64decode(blob)
    if raw[:len(KEK_MARKER)] == KEK_MARKER:
        raw = _kek_unwrap(raw)
    if raw[:len(CHUNKED_MARKER)] == CHUNKED_MARKER:
        dek = raw[len(CHUNKED_MARKER):]
        return dek, b"", True
    else:
        nonce = raw[:12]
        dek = raw[12:]
        return dek, nonce, False
