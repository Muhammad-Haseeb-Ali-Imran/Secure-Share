import hashlib
import os
import struct
import time
import pyotp
import pytest
from conftest import make_user, promote
from app.config import settings
from app.database import SessionLocal
from app.models import User
from app.security import encrypt_file, decrypt_stream, DecryptionError, safe_filename

MB = 1024 * 1024


def upload(client, headers, data=b"hello secureshare", name="note.txt"):
    r = client.post("/files/upload", headers=headers, files={"file": (name, data, "text/plain")})
    assert r.status_code == 201, r.text
    return r.json()


# ---------------- auth ----------------
def test_register_login_me(client, alice):
    r = client.get("/auth/me", headers=alice)
    assert r.status_code == 200 and r.json()["username"] == "alice" and r.json()["role"] == "user"
    assert "password" not in r.text


def test_duplicate_register_rejected(client, alice):
    r = client.post("/auth/register", json={"username": "Alice", "email": "x@example.com", "password": "password123"})
    assert r.status_code == 400


def test_weak_input_rejected(client):
    assert client.post("/auth/register", json={"username": "ab", "email": "a@b.com", "password": "password123"}).status_code == 422
    assert client.post("/auth/register", json={"username": "okname", "email": "bad", "password": "password123"}).status_code == 422
    assert client.post("/auth/register", json={"username": "okname", "email": "a@b.com", "password": "short"}).status_code == 422


def test_bad_login_and_throttle(client, alice):
    for _ in range(5):
        assert client.post("/auth/login", json={"username": "alice", "password": "wrong-pass"}).status_code == 401
    # Even the correct password is blocked while throttled
    assert client.post("/auth/login", json={"username": "alice", "password": "password123"}).status_code == 429


def test_unknown_user_login(client):
    assert client.post("/auth/login", json={"username": "nobody", "password": "whatever123"}).status_code == 401


def test_auth_required(client):
    assert client.get("/files").status_code == 401
    assert client.get("/files", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_mandatory_2fa_enrollment_and_subsequent_login(client):
    assert client.post("/auth/register", json={"username": "eve", "email": "eve@example.com", "password": "password123"}).status_code == 201

    # First login returns setup QR + secret + pending token, never an access_token
    r = client.post("/auth/login", json={"username": "eve", "password": "password123"})
    assert r.status_code == 200
    ch = r.json()
    assert ch["requires_2fa"] is True and ch["setup_required"] is True
    assert "access_token" not in ch
    secret = ch["secret"]
    assert secret and ch["otpauth_uri"].startswith("otpauth://totp/SecureShare:")
    assert ch["qr_data_url"].startswith("data:image/svg+xml;base64,")

    # Secret stored in SQLite is encrypted at rest, never plaintext Base32
    db = SessionLocal()
    u = db.query(User).filter(User.username == "eve").first()
    stored_secret, enabled_before = u.totp_secret, u.totp_enabled
    db.close()
    assert stored_secret and secret not in stored_secret and enabled_before is False

    # Pending 2FA token cannot bypass 2FA on protected endpoints
    pending_headers = {"Authorization": f"Bearer {ch['temp_token']}"}
    assert client.get("/auth/me", headers=pending_headers).status_code == 401
    assert client.get("/files", headers=pending_headers).status_code == 401

    # Wrong 6-digit code fails
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    wrong_code = "000000" if valid_code != "000000" else "111111"
    assert client.post("/auth/login/2fa", json={"temp_token": ch["temp_token"], "code": wrong_code}).status_code == 401

    # Valid 6-digit code activates 2FA and issues access_token
    r_ok = client.post("/auth/login/2fa", json={"temp_token": ch["temp_token"], "code": valid_code})
    assert r_ok.status_code == 200 and "access_token" in r_ok.json()
    eve_headers = {"Authorization": f"Bearer {r_ok.json()['access_token']}"}
    me = client.get("/auth/me", headers=eve_headers)
    assert me.status_code == 200 and me.json()["totp_enabled"] is True
    assert "totp_secret" not in me.text

    # Replaying the exact same 30-second code is blocked
    r_replay = client.post("/auth/login/2fa", json={"temp_token": ch["temp_token"], "code": valid_code})
    assert r_replay.status_code == 401 and "already used" in r_replay.text

    # Subsequent login never exposes secret or QR again
    r2 = client.post("/auth/login", json={"username": "eve", "password": "password123"})
    assert r2.status_code == 200
    ch2 = r2.json()
    assert ch2["requires_2fa"] is True and ch2["setup_required"] is False
    assert ch2["secret"] is None and ch2["otpauth_uri"] is None and ch2["qr_data_url"] is None

    next_code = totp.at(int(time.time()) + 30)
    r2_ok = client.post("/auth/login/2fa", json={"temp_token": ch2["temp_token"], "code": next_code})
    assert r2_ok.status_code == 200 and "access_token" in r2_ok.json()


def test_2fa_code_brute_force_throttle_and_token_scope(client, alice):
    assert client.post("/auth/register", json={"username": "frank", "email": "frank@example.com", "password": "password123"}).status_code == 201
    ch = client.post("/auth/login", json={"username": "frank", "password": "password123"}).json()
    valid_code = pyotp.TOTP(ch["secret"]).now()
    wrong_code = "999999" if valid_code != "999999" else "888888"

    # Full access tokens cannot be passed as temp_token to /auth/login/2fa
    alice_token = alice["Authorization"].split(" ", 1)[1]
    assert client.post("/auth/login/2fa", json={"temp_token": alice_token, "code": valid_code}).status_code == 401

    for _ in range(5):
        assert client.post("/auth/login/2fa", json={"temp_token": ch["temp_token"], "code": wrong_code}).status_code == 401
    # Even the valid code is blocked while throttled
    assert client.post("/auth/login/2fa", json={"temp_token": ch["temp_token"], "code": valid_code}).status_code == 429


# ---------------- upload / download ----------------
def test_upload_download_roundtrip_and_hash(client, alice):
    data = os.urandom(3 * MB + 123)  # spans several encryption segments
    rec = upload(client, alice, data, "big.bin")
    assert rec["size"] == len(data) and rec["sha256"] == hashlib.sha256(data).hexdigest()
    r = client.get(f"/files/{rec['id']}", headers=alice)
    assert r.status_code == 200 and r.content == data
    assert r.headers["x-content-sha256"] == rec["sha256"]


def test_stored_file_is_encrypted(client, alice):
    marker = b"PLAINTEXT-MARKER-" * 50
    rec = upload(client, alice, marker, "m.txt")
    stored = [f for f in os.listdir(settings.upload_dir)]
    blob = b"".join(open(os.path.join(settings.upload_dir, f), "rb").read() for f in stored)
    assert b"PLAINTEXT-MARKER" not in blob
    assert client.get(f"/files/{rec['id']}", headers=alice).content == marker


def test_size_limit(client, alice):
    r = client.post("/files/upload", headers=alice, files={"file": ("big.bin", b"x" * (6 * MB))})
    assert r.status_code == 413
    assert os.listdir(settings.TEMP_DIR) == []  # temp file cleaned up


def test_empty_file_rejected(client, alice):
    r = client.post("/files/upload", headers=alice, files={"file": ("e.txt", b"")})
    assert r.status_code == 400


def test_filename_sanitised(client, alice):
    rec = upload(client, alice, b"x", "../../etc/passwd")
    assert rec["original_name"] == "passwd"
    assert safe_filename("..\\..\\evil.exe") == "evil.exe"
    assert safe_filename("") == "file"


# ---------------- access control / sharing ----------------
def test_other_user_cannot_access(client, alice, bob):
    rec = upload(client, alice, b"private")
    assert client.get(f"/files/{rec['id']}", headers=bob).status_code == 404
    assert client.delete(f"/files/{rec['id']}", headers=bob).status_code == 404
    assert rec["id"] not in [f["id"] for f in client.get("/files", headers=bob).json()]


def test_share_download_revoke(client, alice, bob, carol):
    rec = upload(client, alice, b"shared secret")
    r = client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "bob"})
    assert r.status_code == 201
    share_id = r.json()["id"]
    # duplicate
    assert client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "bob"}).status_code == 409
    # bob can see + download, but not delete or re-share
    assert rec["id"] in [f["id"] for f in client.get("/files", headers=bob).json()]
    assert client.get(f"/files/{rec['id']}", headers=bob).content == b"shared secret"
    assert client.delete(f"/files/{rec['id']}", headers=bob).status_code == 403
    assert client.post(f"/shares?file_id={rec['id']}", headers=bob, json={"shared_with_username": "carol"}).status_code == 404
    # carol still has nothing
    assert client.get(f"/files/{rec['id']}", headers=carol).status_code == 404
    # bob can't revoke alice's share; alice can
    assert client.delete(f"/shares/{share_id}", headers=bob).status_code == 404
    assert client.delete(f"/shares/{share_id}", headers=alice).status_code == 200
    assert client.get(f"/files/{rec['id']}", headers=bob).status_code == 404


def test_share_without_download_permission(client, alice, bob):
    rec = upload(client, alice, b"view only")
    client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "bob", "can_download": False})
    assert client.get(f"/files/{rec['id']}", headers=bob).status_code == 404


def test_share_errors(client, alice):
    rec = upload(client, alice, b"x")
    assert client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "ghost"}).status_code == 404
    assert client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "alice"}).status_code == 400
    assert client.post("/shares?file_id=nope", headers=alice, json={"shared_with_username": "bob"}).status_code == 404


def test_delete_removes_ciphertext(client, alice):
    rec = upload(client, alice, b"to delete")
    before = set(os.listdir(settings.upload_dir))
    assert client.delete(f"/files/{rec['id']}", headers=alice).status_code == 200
    assert len(set(os.listdir(settings.upload_dir))) == len(before) - 1
    assert client.get(f"/files/{rec['id']}", headers=alice).status_code == 404


# ---------------- chunked upload ----------------
def init_chunked(client, h, data, **kw):
    cs = settings.chunk_size_bytes
    body = {"original_name": "chunked.bin", "total_size": len(data), "total_chunks": -(-len(data) // cs),
            "sha256_expected": hashlib.sha256(data).hexdigest()}
    body.update(kw)
    return client.post("/files/upload/init", headers=h, json=body)


def send_chunk(client, h, sid, data, i):
    cs = settings.chunk_size_bytes
    return client.post(f"/files/upload/{sid}/chunk", headers=h, data={"index": str(i)},
                       files={"chunk": ("c", data[i * cs:(i + 1) * cs])})


def test_chunked_out_of_order_resume_and_uneven(client, alice):
    data = os.urandom(2 * MB + 4321)  # 3 chunks, last one short
    r = init_chunked(client, alice, data)
    assert r.status_code == 200
    sid = r.json()["session_id"]
    # out of order, with a repeat
    assert send_chunk(client, alice, sid, data, 2).status_code == 200
    assert send_chunk(client, alice, sid, data, 0).status_code == 200
    assert send_chunk(client, alice, sid, data, 0).status_code == 200
    st = client.get(f"/files/upload/{sid}/status", headers=alice).json()
    assert st["received_indices"] == [0, 2] and st["received_chunks"] == 2
    # completing early must fail and name the missing chunk
    r = client.post(f"/files/upload/{sid}/complete", headers=alice)
    assert r.status_code == 400 and "[1]" in r.text
    assert send_chunk(client, alice, sid, data, 1).status_code == 200
    r = client.post(f"/files/upload/{sid}/complete", headers=alice)
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["sha256"] == hashlib.sha256(data).hexdigest()
    assert client.get(f"/files/{rec['id']}", headers=alice).content == data
    # session is gone
    assert client.get(f"/files/upload/{sid}/status", headers=alice).status_code == 404


def test_chunked_checksum_mismatch(client, alice):
    data = os.urandom(MB + 10)
    sid = init_chunked(client, alice, data, sha256_expected="0" * 64).json()["session_id"]
    send_chunk(client, alice, sid, data, 0)
    send_chunk(client, alice, sid, data, 1)
    r = client.post(f"/files/upload/{sid}/complete", headers=alice)
    assert r.status_code == 400 and "Checksum" in r.text


def test_chunked_validation(client, alice, bob):
    data = os.urandom(MB + 10)
    assert init_chunked(client, alice, data, total_chunks=7).status_code == 400   # wrong chunk count
    assert init_chunked(client, alice, b"x" * (6 * MB)).status_code == 413        # too big
    sid = init_chunked(client, alice, data).json()["session_id"]
    assert send_chunk(client, alice, sid, data, 5).status_code == 400             # bad index
    wrong = client.post(f"/files/upload/{sid}/chunk", headers=alice, data={"index": "0"}, files={"chunk": ("c", b"short")})
    assert wrong.status_code == 400                                               # wrong length
    assert send_chunk(client, bob, sid, data, 0).status_code == 404               # someone else's session
    assert client.delete(f"/files/upload/{sid}", headers=alice).status_code == 200


# ---------------- encryption layer ----------------
def test_tamper_and_truncation_detected(tmp_path):
    src, enc = tmp_path / "p", tmp_path / "e"
    src.write_bytes(os.urandom(2 * MB + 5))
    encrypt_file(str(src), str(enc))
    assert b"".join(decrypt_stream(str(enc))) == src.read_bytes()

    good = enc.read_bytes()
    flipped = bytearray(good); flipped[100] ^= 1
    enc.write_bytes(bytes(flipped))
    with pytest.raises(DecryptionError):
        list(decrypt_stream(str(enc)))

    # cut off the final segment at a clean boundary -> must be caught via the "last" flag
    seg1_len = 4 + 5 + 12 + MB + 16
    enc.write_bytes(good[:seg1_len])
    with pytest.raises(DecryptionError):
        list(decrypt_stream(str(enc)))


def test_tampered_download_returns_integrity_error_and_audits(client, alice):
    before = set(os.listdir(settings.upload_dir))
    data = os.urandom(MB + 100)  # 2 segments
    rec = upload(client, alice, data, "secret.pdf")
    added = set(os.listdir(settings.upload_dir)) - before
    assert len(added) == 1
    enc_path = os.path.join(settings.upload_dir, next(iter(added)))
    raw = bytearray(open(enc_path, "rb").read())
    raw[-10] ^= 0xFF  # tamper inside segment 2 (index 1)
    with open(enc_path, "wb") as f:
        f.write(raw)

    r = client.get(f"/files/{rec['id']}", headers=alice)
    assert r.status_code == 500
    body = r.json()
    assert body["code"] == "INTEGRITY_FAILED"
    assert body["reason"] == "auth_failed"
    assert body["segment"] == 1
    assert "Integrity check failed" in body["detail"]

    logs = client.get("/transfers", headers=alice).json()
    dl_logs = [x for x in logs if x["action"] == "download" and x["file_id"] == rec["id"]]
    assert dl_logs and dl_logs[0]["status"] == "failed"
    assert "integrity check failed" in (dl_logs[0]["detail"] or "")


def test_encrypt_exact_multiple_and_tiny(tmp_path):
    for size in (1, MB, 2 * MB):
        src, enc = tmp_path / "p", tmp_path / "e"
        data = os.urandom(size)
        src.write_bytes(data)
        encrypt_file(str(src), str(enc))
        assert b"".join(decrypt_stream(str(enc))) == data


# ---------------- admin + audit ----------------
def test_admin_rbac_and_audit(client, alice, bob):
    assert client.get("/admin/users", headers=bob).status_code == 403
    assert client.get("/admin/transfers", headers=bob).status_code == 403
    carol_h = make_user(client, "dave")
    promote("dave")
    users = client.get("/admin/users", headers=carol_h).json()
    bob_id = next(u["id"] for u in users if u["username"] == "bob")
    # admin can't demote self
    dave_id = next(u["id"] for u in users if u["username"] == "dave")
    assert client.patch(f"/admin/users/{dave_id}", headers=carol_h, json={"is_active": False}).status_code == 400
    # audit trail exists for alice
    t = client.get("/transfers", headers=alice).json()
    actions = {x["action"] for x in t}
    assert {"register", "login", "upload"} <= actions
    # disabling bob locks him out immediately even with a valid token
    assert client.patch(f"/admin/users/{bob_id}", headers=carol_h, json={"is_active": False}).status_code == 200
    assert client.get("/auth/me", headers=bob).status_code == 401
    assert client.patch(f"/admin/users/{bob_id}", headers=carol_h, json={"is_active": True}).status_code == 200
    assert client.get("/auth/me", headers=bob).status_code == 200


def test_public_config_and_usernames(client, alice, bob):
    cfg = client.get("/config").json()
    assert cfg["chunk_size"] == settings.chunk_size_bytes and cfg["max_file_size"] == settings.max_file_size_bytes
    rec = upload(client, alice, b"names")
    assert rec["owner_username"] == "alice"
    sh = client.post(f"/shares?file_id={rec['id']}", headers=alice, json={"shared_with_username": "bob"}).json()
    assert sh["shared_with_username"] == "bob"
