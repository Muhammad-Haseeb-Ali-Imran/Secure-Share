import base64
import hmac
import io
import os
import struct
import time
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional, Iterator

import jwt
import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings

# ---------------- Passwords (Argon2id) ----------------
_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def hash_password(p: str) -> str:
    return _ph.hash(p)


def verify_password(p: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, p)
    except Exception:
        return False


def burn_password_time(p: str) -> None:
    """Spend the same time as a real check so unknown usernames can't be detected by timing."""
    verify_password(p, _DUMMY_HASH)


# ---------------- JWT ----------------
def create_access_token(subject: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "typ": "access",
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_pending_2fa_token(subject: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "typ": "2fa_pending",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except jwt.PyJWTError:
        return None


# ---------------- TOTP (Google Authenticator / RFC 6238) ----------------
TOTP_ISSUER = "SecureShare"


def _totp_aes() -> AESGCM:
    subkey = hmac.new(_key(), b"secureshare-totp-secret-v1", hashlib.sha256).digest()
    return AESGCM(subkey)


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, user_id: str) -> str:
    nonce = os.urandom(12)
    ct = _totp_aes().encrypt(nonce, secret.encode("utf-8"), f"totp:{user_id}".encode("utf-8"))
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_totp_secret(token: str, user_id: str) -> Optional[str]:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) <= 12:
            return None
        pt = _totp_aes().decrypt(raw[:12], raw[12:], f"totp:{user_id}".encode("utf-8"))
        return pt.decode("utf-8")
    except Exception:
        return None


def totp_provisioning_uri(secret: str, account_name: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=TOTP_ISSUER)


def totp_qr_data_url(uri: str) -> str:
    qr = qrcode.QRCode(border=2, box_size=8)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def verify_totp_code(secret: str, code: str, last_step: Optional[int] = None) -> tuple[Optional[int], bool]:
    """Verify a 6-digit TOTP code (+/- 1 window for clock skew) and block replay. Returns (matched_step, is_replay)."""
    cleaned = (code or "").strip()
    if len(cleaned) != 6 or not cleaned.isdigit():
        return None, False
    totp = pyotp.TOTP(secret)
    current_step = int(time.time()) // totp.interval
    replayed = False
    for offset in (0, -1, 1):
        step = current_step + offset
        if hmac.compare_digest(totp.at(step * totp.interval), cleaned):
            if last_step is not None and step <= last_step:
                replayed = True
                continue
            return step, False
    return None, replayed


# ---------------- Hashing ----------------
def sha256_file(path: str, block_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(block_size), b""):
            h.update(block)
    return h.hexdigest()


# ---------------- AES-256-GCM at rest (segmented, streaming) ----------------
# File layout:  MAGIC | segment | segment | ...
# Segment:      last_flag(1) | ct_len(4, big-endian) | nonce(12) | ciphertext+tag
# AAD of each segment = segment_index(8) + last_flag(1), so segments can't be
# reordered, dropped, or truncated without the tag check failing.
MAGIC = b"SSE1"
SEGMENT = 1024 * 1024


class DecryptionError(Exception):
    def __init__(self, message: str, *, segment: Optional[int] = None, reason: Optional[str] = None):
        super().__init__(message)
        self.segment = segment
        self.reason = reason or message


def _key() -> bytes:
    return bytes.fromhex(settings.AES_KEY_HEX)


def _write_segment(out, aes: AESGCM, data: bytes, index: int, last: bool) -> None:
    flag = 1 if last else 0
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, data, struct.pack(">QB", index, flag))
    out.write(struct.pack(">BI", flag, len(ct)))
    out.write(nonce)
    out.write(ct)


def encrypt_file(src_path: str, dst_path: str) -> None:
    aes = AESGCM(_key())
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        dst.write(MAGIC)
        cur = src.read(SEGMENT)
        index = 0
        while True:
            nxt = src.read(SEGMENT)
            last = not nxt
            _write_segment(dst, aes, cur, index, last)
            if last:
                break
            cur, index = nxt, index + 1


def decrypt_stream(path: str) -> Iterator[bytes]:
    """Yield plaintext segment by segment. Raises DecryptionError on tampering/truncation."""
    aes = AESGCM(_key())
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise DecryptionError("bad file header", reason="bad_header")
        index = 0
        while True:
            head = f.read(5)
            if not head:
                raise DecryptionError("file truncated", segment=index, reason="truncated")
            if len(head) < 5:
                raise DecryptionError("corrupt segment header", segment=index, reason="corrupt_header")
            flag, ct_len = struct.unpack(">BI", head)
            nonce = f.read(12)
            ct = f.read(ct_len)
            if len(nonce) != 12 or len(ct) != ct_len:
                raise DecryptionError("file truncated", segment=index, reason="truncated")
            try:
                yield aes.decrypt(nonce, ct, struct.pack(">QB", index, flag))
            except Exception:
                raise DecryptionError("authentication failed", segment=index, reason="auth_failed")
            if flag == 1:
                return
            index += 1


def verify_encrypted_file(path: str, expected_size: Optional[int] = None) -> None:
    """Verify every encrypted segment's header, length, AAD, and GCM tag before streaming."""
    total = 0
    for chunk in decrypt_stream(path):
        total += len(chunk)
    if expected_size is not None and total != expected_size:
        raise DecryptionError("decrypted size mismatch", reason="size_mismatch")


# ---------------- Filenames ----------------
def safe_filename(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/"))
    keep = "-_. ()[]"
    cleaned = "".join(c for c in name if c.isalnum() or c in keep).strip().lstrip(".")
    return cleaned[:200] or "file"
  