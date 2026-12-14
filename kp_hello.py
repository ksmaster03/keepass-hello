"""kp_hello.py - unlock a KeePass master password with Windows Hello, for kp.py.

Replaces typing the master password; someone still has to scan at the machine every time.

How the master password is protected (3 layers):
  1. Windows Hello keeps an RSA key in the TPM and signs only after a fingerprint/face scan.
  2. The signature over a per-enrollment challenge (PKCS#1 v1.5 is deterministic, so the same
     value every time) derives an encryption key and a MAC key. Encryption is HMAC-SHA256 in
     counter mode, sealed with an HMAC tag (encrypt-then-MAC), using only the standard library.
  3. The whole blob is wrapped with DPAPI for the current user, so the file cannot be opened
     on another machine or Windows account.
Secrets are never printed and never written to disk unencrypted.

Requires: pip install winrt-runtime winrt-Windows.Security.Credentials winrt-Windows.Security.Cryptography
          winrt-Windows.Storage.Streams winrt-Windows.Foundation
Normally used through kp.py (hello-enroll / hello-status / hello-remove).

Configuration (environment variables):
    KP_HELLO_KEY_NAME   name of the Windows Hello key (default: KeePassHello)
    KP_HELLO_CHALLENGE  challenge prefix (default: KeePassHello-unlock-v2|); changing it
                        after enrollment makes the stored file unreadable, so enroll again
    KP_HELLO_FILE       encrypted file (default: %LOCALAPPDATA%\\kp-hello\\master.bin)
"""
import asyncio
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import os
import secrets
from pathlib import Path

KEY_NAME = os.environ.get("KP_HELLO_KEY_NAME", "KeePassHello")
BLOB = Path(os.environ.get("KP_HELLO_FILE") or
            Path(os.environ.get("LOCALAPPDATA", "")) / "kp-hello" / "master.bin")
MAGIC = b"KPH2"
CHALLENGE_PREFIX = os.environ.get("KP_HELLO_CHALLENGE", "KeePassHello-unlock-v2|").encode("utf-8")


class HelloError(Exception):
    """code: 2 cancelled by user · 3 not enrolled · 4 file tampered or key changed · 5 other"""

    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


# ---------- DPAPI (CurrentUser) via ctypes ----------
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(_DATA_BLOB),
                   ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DATA_BLOB)]
    fn.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    inb = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _DATA_BLOB()
    if not fn(ctypes.byref(inb), None, None, None, None, 0x1, ctypes.byref(out)):  # 0x1 = UI_FORBIDDEN
        raise HelloError(4, "DPAPI could not open the file (different machine or Windows account?)")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


# ---------- encryption with the standard library ----------
def _keys(sig: bytes):
    return (hmac.new(sig, b"kp-hello-enc", hashlib.sha256).digest(),
            hmac.new(sig, b"kp-hello-mac", hashlib.sha256).digest())


def _xor_stream(key: bytes, iv: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 32):
        block = hmac.new(key, iv + (i // 32).to_bytes(8, "big"), hashlib.sha256).digest()
        out += bytes(a ^ b for a, b in zip(data[i:i + 32], block))
    return bytes(out)


# ---------- Windows Hello ----------
def _winrt():
    try:
        from winrt.windows.security.credentials import (KeyCredentialCreationOption,
                                                         KeyCredentialManager, KeyCredentialStatus)
        from winrt.windows.security.cryptography import CryptographicBuffer
    except ImportError as e:
        raise HelloError(5, f"pywinrt is not installed ({e.name})") from e
    return KeyCredentialManager, KeyCredentialStatus, KeyCredentialCreationOption, CryptographicBuffer


def _check(status, what: str):
    _, S, _, _ = _winrt()
    if status == S.SUCCESS:
        return
    if status in (S.USER_CANCELED, S.USER_PREFERS_PASSWORD):
        raise HelloError(2, f"{what}: cancelled by user")
    if status == S.NOT_FOUND:
        raise HelloError(3, f"{what}: Hello key not found (run kp.py hello-enroll)")
    raise HelloError(5, f"{what}: {status}")


async def _sign(cred, challenge: bytes) -> bytes:
    _, _, _, CB = _winrt()
    r = await cred.request_sign_async(CB.create_from_byte_array(challenge))
    _check(r.status, "Hello sign")
    return bytes(memoryview(r.result))


async def _enroll(pw: str):
    KCM, _, Opt, _ = _winrt()
    if not await KCM.is_supported_async():
        raise HelloError(5, "Windows Hello is not set up on this machine")
    r = await KCM.request_create_async(KEY_NAME, Opt.REPLACE_EXISTING)
    _check(r.status, "create Hello key")
    salt, iv = secrets.token_bytes(32), secrets.token_bytes(16)
    challenge = CHALLENGE_PREFIX + salt
    sig = await _sign(r.credential, challenge)
    # Everything depends on the signature being identical every time: check once at enrollment
    if not hmac.compare_digest(sig, await _sign(r.credential, challenge)):
        raise HelloError(5, "Hello signatures on this machine are not deterministic; cannot derive a key")
    enc, mac = _keys(sig)
    body = MAGIC + salt + iv + _xor_stream(enc, iv, pw.encode("utf-8"))
    BLOB.parent.mkdir(parents=True, exist_ok=True)
    BLOB.write_bytes(_dpapi(body + hmac.new(mac, body, hashlib.sha256).digest(), protect=True))


async def _unlock() -> str:
    if not BLOB.exists():
        raise HelloError(3, "not enrolled (no file)")
    raw = _dpapi(BLOB.read_bytes(), protect=False)
    if len(raw) < 4 + 32 + 16 + 1 + 32 or raw[:4] != MAGIC:
        raise HelloError(4, "invalid file format")
    body, tag = raw[:-32], raw[-32:]
    salt, iv, ct = body[4:36], body[36:52], body[52:]
    KCM, _, _, _ = _winrt()
    r = await KCM.open_async(KEY_NAME)
    _check(r.status, "open Hello key")
    enc, mac = _keys(await _sign(r.credential, CHALLENGE_PREFIX + salt))
    if not hmac.compare_digest(tag, hmac.new(mac, body, hashlib.sha256).digest()):
        raise HelloError(4, "integrity check failed (Hello key changed?); run kp.py hello-enroll again")
    return _xor_stream(enc, iv, ct).decode("utf-8")


async def _status() -> str:
    KCM, S, _, _ = _winrt()
    r = await KCM.open_async(KEY_NAME)
    if BLOB.exists() and r.status == S.SUCCESS:
        return "enrolled"
    return f"not-enrolled (key={r.status}, file={BLOB.exists()})"


async def _remove():
    BLOB.unlink(missing_ok=True)
    try:
        KCM, _, _, _ = _winrt()
        await KCM.delete_async(KEY_NAME)
    except Exception:
        pass  # no key is the same as removed


# ---------- API used by kp.py ----------
def enrolled_file_exists() -> bool:
    return BLOB.exists()


def enroll(pw: str):
    asyncio.run(_enroll(pw))


def unlock() -> str:
    return asyncio.run(_unlock())


def status() -> str:
    return asyncio.run(_status())


def remove():
    asyncio.run(_remove())
