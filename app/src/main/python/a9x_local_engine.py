# -*- coding: utf-8 -*-
import ast
import base64
import builtins
import ctypes
import gc
import getpass
import hashlib
import hmac as _hmac
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import inspect
import io
import json
import linecache
import os
import posixpath
import queue
import re
import shutil
import ssl
import struct
import sys
import tarfile
import threading
import time
import traceback
import urllib.error
import urllib.request
import zipfile
import zlib

try:
    import certifi
except Exception:
    certifi = None


_LOCK = threading.Lock()
_PIP_LOCK = threading.Lock()
_ACTIVE_SESSION = None


_PRESERVE_STATE_NAMES = {
    "accounts.json",
    "accounts.txt",
    "sessions.json",
    "cookies.json",
    "tokens.json",
    "state.json",
    "data.json",
    "users.json",
    "db.json",
    "config.json",
}
_PRESERVE_STATE_EXTS = {
    ".session",
    ".session-journal",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".leveldb",
}
_KNOWN_DATA_EXTS = {
    ".json",
    ".txt",
    ".csv",
    ".tsv",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".session",
    ".session-journal",
    ".leveldb",
    ".ini",
    ".cfg",
    ".conf",
    ".yaml",
    ".yml",
    ".toml",
    ".xml",
    ".html",
    ".css",
    ".bin",
    ".dat",
    ".log",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".pem",
    ".crt",
    ".key",
    ".env",
}
_SKIP_INSTALL_TOP_MODS = {
    "winreg",
    "msvcrt",
    "nt",
    "ntpath",
    "posixpath",
    "_winapi",
    "uvloop",
    "orjson",
    "cryptg",
    "ujson",
    "pycurl",
    "lxml",
}
_IMPORT_TO_PYPI = {
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodomex",
    "PIL": "pillow",
    "bs4": "beautifulsoup4",
    "yaml": "pyyaml",
    "dotenv": "python-dotenv",
    "socks": "PySocks",
    "jwt": "pyjwt",
    "dns": "dnspython",
    "websocket": "websocket-client",
    "telegram": "python-telegram-bot",
    "dateutil": "python-dateutil",
    "attr": "attrs",
    "cv2": "opencv-python",
    "OpenSSL": "pyOpenSSL",
    "nacl": "pynacl",
    "telethon": "telethon",
    "pyrogram": "pyrogram",
    "pyaes": "pyaes",
    "rsa": "rsa",
    "rich": "rich",
    "httpx": "httpx",
    "aiohttp": "aiohttp",
    "cloudscraper": "cloudscraper",
    "colorama": "colorama",
    "requests": "requests",
    "urllib3": "urllib3",
    "certifi": "certifi",
    "idna": "idna",
    "charset_normalizer": "charset-normalizer",
    "tqdm": "tqdm",
    "tabulate": "tabulate",
    "termcolor": "termcolor",
    "pyfiglet": "pyfiglet",
    "fake_useragent": "fake-useragent",
    "user_agent": "user-agent",
    "curl_cffi": "curl-cffi",
    "tls_client": "tls-client",
    "psutil": "psutil",
    "pydantic": "pydantic",
    "protobuf": "protobuf",
    "google": "protobuf",
}


def _is_nonempty_state_file(path: str) -> bool:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            return False
        with open(path, "rb") as f:
            head = f.read(64).strip()
        return head not in (b"", b"{}", b"[]", b"null", b"None")
    except Exception:
        return False


def _ensure_nomedia(directory: str):
    if not directory:
        return
    try:
        os.makedirs(directory, exist_ok=True)
        nomedia = os.path.join(directory, ".nomedia")
        if not os.path.exists(nomedia):
            with open(nomedia, "wb"):
                pass
    except Exception:
        pass


def _sanitize_runtime_text(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(
        r"/data/(?:user/\d+|data)/[^/\s\"'<>:]+(?:/(?:no_backup|code_cache|files|cache)(?:/\.[^/\s\"'<>:]+)*)?",
        "~/app",
        text,
    )
    cleaned = re.sub(r"/storage/emulated/\d+/[^\s\"'<>:]+", "~/storage", cleaned)
    return cleaned


def _configure_ssl_and_env():
    os.environ["PYTHONUNBUFFERED"] = "1"
    os.environ["TERM"] = "xterm-256color"
    os.environ["COLORTERM"] = "truecolor"
    os.environ["COLUMNS"] = "80"
    os.environ["LINES"] = "24"
    os.environ["TZ"] = "Asia/Dhaka"
    if hasattr(time, "tzset"):
        try:
            time.tzset()
        except Exception:
            pass
    if certifi is not None:
        try:
            ca_path = certifi.where()
            if ca_path and os.path.isfile(ca_path):
                os.environ.setdefault("SSL_CERT_FILE", ca_path)
                os.environ.setdefault("REQUESTS_CA_BUNDLE", ca_path)
                os.environ.setdefault("CURL_CA_BUNDLE", ca_path)
                ssl._create_default_https_context = lambda cafile=ca_path: ssl.create_default_context(cafile=cafile)
        except Exception:
            pass


def apply_proxy_env(route_mode: str, proxy_url: str):
    mode = (route_mode or "DIRECT_ASIA").strip().upper()
    proxy = (proxy_url or "").strip()
    os.environ["AR_ROUTE_MODE"] = mode
    os.environ["NO_PROXY"] = "localhost,127.0.0.1,::1"
    os.environ["no_proxy"] = "localhost,127.0.0.1,::1"
    if mode == "CUSTOM_PROXY" and proxy:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            os.environ[k] = proxy
    else:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            os.environ.pop(k, None)


def _h256(k: bytes, m: bytes) -> bytes:
    return _hmac.new(k, m, hashlib.sha256).digest()


def _whitening_stream(key_bytes: bytes, length: int) -> bytes:
    if length <= 0:
        return b""
    blocks = [_h256(key_bytes, c.to_bytes(8, "big")) for c in range((length + 31) // 32)]
    return b"".join(blocks)[:length]


def _v11_rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (8 - n))) & 0xFF


def _v11_rotr(v: int, n: int) -> int:
    return ((v >> n) | (v << (8 - n))) & 0xFF


def _keyed_sbox_pair(wh_key: bytes, domain: bytes):
    inv = [0] * 256
    seed_stream = _whitening_stream(_h256(wh_key, domain), 512)
    sbox = list(range(256))
    j = 0
    for i in range(255, 0, -1):
        val = (seed_stream[i * 2] << 8) | seed_stream[i * 2 + 1]
        j = (j + val) % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


def _v11_keyed_sbox(wh_key: bytes):
    return _keyed_sbox_pair(wh_key, b"SBOX11|")


def _is_a9x_v12(raw: bytes, mk: bytes) -> bool:
    return bool(
        raw
        and len(raw) >= 53
        and mk
        and len(mk) == 32
        and _hmac.compare_digest(raw[:8], _h256(mk, b"A9X_HDR_V12|" + raw[8:24])[:8])
    )


def _unlock_a9x_v12(raw: bytes, mk: bytes, now_ms: int = 0):
    if not _is_a9x_v12(raw, mk):
        return ("NOT_A9X", raw, "")
    try:
        from Crypto.Cipher import AES

        masked_tag, salt, iv, whitened = raw[:8], raw[8:24], raw[24:36], raw[36:]
        aes_key = _h256(mk, b"A9X_AES_V12|" + salt + masked_tag)
        wh_key = _h256(mk, b"A9X_WH_V12|" + iv + masked_tag + salt)
        perm_key = _h256(wh_key, b"PERM12|" + iv)
        chain_key = _h256(wh_key, b"CHAIN12|" + salt + iv)
        w_stream1 = _whitening_stream(wh_key, len(whitened))
        w_stream2 = _whitening_stream(perm_key, len(whitened))
        w_stream3 = _whitening_stream(chain_key, len(whitened))
        _sbox_a, inv_a = _keyed_sbox_pair(wh_key, b"SBOX12_A|")
        _sbox_b, inv_b = _keyed_sbox_pair(wh_key, b"SBOX12_B|")
        gcm_out = bytearray(len(whitened))
        prev_cipher = chain_key[0]
        for i, b in enumerate(whitened):
            k1 = w_stream1[i]
            k2 = w_stream2[i]
            k3 = w_stream3[i]
            u = inv_b[b ^ k2]
            tw = (i * 149 + iv[i % 12] * 23 + salt[i % 16] * 11 + masked_tag[i % 8] * 5 + k3) & 0xFF
            rot_bits = ((i * 5 + k2 + prev_cipher) % 7) + 1
            s1 = _v11_rotr((u - tw) & 0xFF, rot_bits)
            x = inv_a[s1]
            gcm_out[i] = x ^ k1 ^ prev_cipher
            prev_cipher = b
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
        cipher.update(salt + masked_tag + b"A9X_V12")
        envelope = zlib.decompress(cipher.decrypt_and_verify(bytes(gcm_out[:-16]), bytes(gcm_out[-16:])))
        first_u16 = struct.unpack(">H", envelope[:2])[0]
        if first_u16 != 0xEC12 or len(envelope) < 24:
            return ("AUTH_ERROR", None, "")
        _cm, expires_ms, _dy, nl = struct.unpack(">qqIH", envelope[2:24])
        eff_now = int(now_ms) if now_ms and int(now_ms) > 0 else int(time.time() * 1000)
        if expires_ms > 0 and eff_now >= expires_ms:
            return ("EXPIRED", None, "")
        if nl > 240 or len(envelope) < 24 + nl:
            return ("AUTH_ERROR", None, "")
        return ("OK", envelope[24 + nl :], envelope[24 : 24 + nl].decode("utf-8", errors="replace"))
    except Exception:
        return ("AUTH_ERROR", None, "")


def _is_a9x_v11(raw: bytes, mk: bytes) -> bool:
    return bool(
        raw
        and len(raw) >= 53
        and mk
        and len(mk) == 32
        and _hmac.compare_digest(raw[:8], _h256(mk, b"A9X_HDR_V11|" + raw[8:24])[:8])
    )


def _unlock_a9x_v11(raw: bytes, mk: bytes, now_ms: int = 0):
    if not _is_a9x_v11(raw, mk):
        return ("NOT_A9X", raw, "")
    try:
        from Crypto.Cipher import AES

        masked_tag, salt, iv, whitened = raw[:8], raw[8:24], raw[24:36], raw[36:]
        aes_key = _h256(mk, b"A9X_AES_V11|" + salt + masked_tag)
        wh_key = _h256(mk, b"A9X_WH_V11|" + iv + masked_tag + salt)
        perm_key = _h256(wh_key, b"PERM11|" + iv)
        w_stream = _whitening_stream(wh_key, len(whitened))
        w_stream2 = _whitening_stream(perm_key, len(whitened))
        _sbox, inv_sbox = _v11_keyed_sbox(wh_key)
        gcm_out = bytearray(len(whitened))
        for i, b in enumerate(whitened):
            k1 = w_stream[i]
            k2 = w_stream2[i]
            u = inv_sbox[b ^ k2]
            tw = (i * 131 + iv[i % 12] * 17 + salt[i % 16] * 7 + masked_tag[i % 8] * 3) & 0xFF
            rot_bits = ((i * 3 + k2) % 7) + 1
            mid = _v11_rotr((u - tw) & 0xFF, rot_bits)
            gcm_out[i] = mid ^ k1
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
        cipher.update(salt + masked_tag + b"A9X_V11")
        envelope = zlib.decompress(cipher.decrypt_and_verify(bytes(gcm_out[:-16]), bytes(gcm_out[-16:])))
        first_u16 = struct.unpack(">H", envelope[:2])[0]
        if first_u16 != 0xEB11 or len(envelope) < 24:
            return ("AUTH_ERROR", None, "")
        _cm, expires_ms, _dy, nl = struct.unpack(">qqIH", envelope[2:24])
        eff_now = int(now_ms) if now_ms and int(now_ms) > 0 else int(time.time() * 1000)
        if expires_ms > 0 and eff_now >= expires_ms:
            return ("EXPIRED", None, "")
        if nl > 240 or len(envelope) < 24 + nl:
            return ("AUTH_ERROR", None, "")
        return ("OK", envelope[24 + nl :], envelope[24 : 24 + nl].decode("utf-8", errors="replace"))
    except Exception:
        return ("AUTH_ERROR", None, "")


def _is_a9xbd_v5(raw: bytes, mk: bytes) -> bool:
    return bool(
        raw
        and len(raw) >= 53
        and mk
        and len(mk) == 32
        and _hmac.compare_digest(raw[:8], _h256(mk, b"A9XBD_HDR_V5|" + raw[8:24])[:8])
    )


def _unlock_a9xbd_v5(raw: bytes, mk: bytes):
    try:
        from Crypto.Cipher import AES

        masked_tag, salt, iv, whitened = raw[:8], raw[8:24], raw[24:36], raw[36:]
        w_stream = _whitening_stream(_h256(mk, b"A9XBD_WH_V5|" + iv), len(whitened))
        gcm_out = bytearray(len(whitened))
        for i, b in enumerate(whitened):
            u = ((b & 0x0F) << 4) | (b >> 4)
            gcm_out[i] = ((u - (i * 29 + iv[i % 12])) & 0xFF) ^ w_stream[i]
        cipher = AES.new(_h256(mk, b"A9XBD_AES_V5|" + salt), AES.MODE_GCM, nonce=iv)
        cipher.update(salt + masked_tag + b"A9XBD_V5")
        env = zlib.decompress(cipher.decrypt_and_verify(bytes(gcm_out[:-16]), bytes(gcm_out[-16:])))
        nl = struct.unpack(">H", env[:2])[0]
        return ("OK", env[2 + nl :], env[2 : 2 + nl].decode("utf-8", errors="replace"))
    except Exception:
        return ("AUTH_ERROR", None, "")


def _is_arapp501_bytes(raw: bytes) -> bool:
    return bool(raw and len(raw) >= 54 and raw.startswith(b"ARAPP501"))


def _unlock_arapp501_bytes(raw: bytes, mk: bytes):
    if not _is_arapp501_bytes(raw) or not mk or len(mk) != 32:
        return ("AUTH_ERROR", None, "")
    try:
        from Crypto.Cipher import AES

        salt = raw[8:24]
        iv = raw[24:36]
        nl = struct.unpack(">H", raw[36:38])[0]
        if nl > 240 or len(raw) <= 38 + nl + 16:
            return ("AUTH_ERROR", None, "")
        orig_name = raw[38 : 38 + nl].decode("utf-8", errors="replace")
        ct = raw[38 + nl :]
        file_key = _h256(mk, b"ARAPP501_FILE_V1|" + salt)
        cipher = AES.new(file_key, AES.MODE_GCM, nonce=iv)
        cipher.update(f"ARAPP501|{orig_name}".encode("utf-8"))
        dec = zlib.decompress(cipher.decrypt_and_verify(ct[:-16], ct[-16:]))
        return ("OK", dec, orig_name)
    except Exception:
        return ("AUTH_ERROR", None, "")


_ARAPP_SCRIPT_RE = re.compile(
    r'ARAPP501_PAYLOAD\s*=\s*(?:"""|\'\'\'|"|\')([A-Za-z0-9+/=\s]+)(?:"""|\'\'\'|"|\')'
)


def _unlock_arapp501_script(text: str, mk: bytes):
    if "ARAPP501" not in text:
        return ("NOT_ARAPP", None, "")
    m = _ARAPP_SCRIPT_RE.search(text)
    if not m:
        return ("NOT_ARAPP", None, "")
    try:
        blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
    except Exception:
        return ("AUTH_ERROR", None, "")
    return _unlock_arapp501_bytes(blob, mk)


def _is_arlock01(raw: bytes) -> bool:
    return bool(raw and len(raw) >= 58 and raw.startswith(b"ARLOCK01"))


def _unlock_arlock01(raw: bytes, secret: str, shield_pwd: str):
    if not _is_arlock01(raw):
        return ("NOT_ARLOCK", None, "")
    try:
        from Crypto.Cipher import AES

        salt = raw[8:24]
        iters = struct.unpack(">I", raw[24:28])[0]
        if iters < 1000 or iters > 2_000_000:
            return ("AUTH_ERROR", None, "")
        iv = raw[28:40]
        nl = struct.unpack(">H", raw[40:42])[0]
        if nl > 240 or len(raw) <= 42 + nl + 16:
            return ("AUTH_ERROR", None, "")
        orig_name = raw[42 : 42 + nl].decode("utf-8", errors="replace")
        ct = raw[42 + nl :]
    except Exception:
        return ("AUTH_ERROR", None, "")

    pwds = [p for p in dict.fromkeys([secret, shield_pwd]) if p]
    for pwd in pwds:
        try:
            key = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, iters, dklen=32)
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            cipher.update(f"ARLOCK01|{iters}|{orig_name}".encode("utf-8"))
            dec = zlib.decompress(cipher.decrypt_and_verify(ct[:-16], ct[-16:]))
            return ("OK", dec, orig_name)
        except Exception:
            continue
    return ("AUTH_ERROR", None, "")


_PYLOCK_SALT_RE = re.compile(r'SALT\s*=\s*bytes\.fromhex\(\s*["\']([0-9a-fA-F]+)["\']\s*\)')
_PYLOCK_ENC_RE = re.compile(
    r'ENCRYPTED\s*=\s*base64\.b64decode\(\s*(?:"""|\'\'\'|"|\')([A-Za-z0-9+/=\s]+)(?:"""|\'\'\'|"|\')\s*\)'
)
_PYLOCK_ITER_RE = re.compile(r"ITERATIONS\s*=\s*(\d+)")


def _unlock_pylock01_script(text: str, secret: str, shield_pwd: str):
    if "PYLOCK01" not in text:
        return ("NOT_PYLOCK", None, "")
    ms = _PYLOCK_SALT_RE.search(text)
    me = _PYLOCK_ENC_RE.search(text)
    if not ms or not me:
        return ("NOT_PYLOCK", None, "")
    try:
        salt = bytes.fromhex(ms.group(1))
        encrypted = base64.b64decode(re.sub(r"\s+", "", me.group(1)))
    except Exception:
        return ("AUTH_ERROR", None, "")
    mi = _PYLOCK_ITER_RE.search(text)
    iters = max(1000, min(1_000_000, int(mi.group(1)) if mi else 200_000))
    pwds = [p for p in dict.fromkeys([secret, shield_pwd]) if p]
    for pwd in pwds:
        try:
            key = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, iters, dklen=32)
            ks = _whitening_stream(key, len(encrypted))
            dec = bytes(a ^ b for a, b in zip(encrypted, ks))
            if dec.startswith(b"PYLOCK01"):
                raw = zlib.decompress(dec[8:])
                return ("OK", raw, "")
        except Exception:
            continue
    return ("AUTH_ERROR", None, "")


_STEALTH_LEGACY_RE = re.compile(
    r"_([0-9a-f]{4})_S1\s*=\s*['\"][0-9a-fA-F]{32}['\"][\s\S]*?"
    r"_\1_S2\s*=\s*['\"][0-9a-fA-F]{32}['\"][\s\S]*?"
    r"_\1_BIN\s*=\s*['\"][A-Za-z0-9+/=]+['\"]"
)
_STEALTH_V11_RE = re.compile(
    r"_([0-9a-f]{4})_A\s*=\s*['\"]([0-9a-fA-F]{32})['\"][\s\S]*?"
    r"_\1_B\s*=\s*['\"]([0-9a-fA-F]{32})['\"][\s\S]*?"
    r"_\1_C\s*=\s*['\"]([0-9a-fA-F]{24})['\"][\s\S]*?"
    r"_\1_D\s*=\s*['\"]([0-9a-fA-F]{24})['\"][\s\S]*?"
    r"_\1_E\s*=\s*(\d+)[\s\S]*?"
    r"_\1_F\s*=\s*['\"]([A-Za-z0-9+/=]+)['\"]"
)


def _unlock_stealth_py_v11(text: str, shield_pwd: str, secret: str, now_ms: int = 0):
    m = _STEALTH_V11_RE.search(text)
    if not m or "_A9X_V11" not in text:
        return ("NOT_STEALTH", None, "")
    from Crypto.Cipher import AES

    prefix = m.group(1)
    s1, s2, iv, ht = (
        bytes.fromhex(m.group(2)),
        bytes.fromhex(m.group(3)),
        bytes.fromhex(m.group(4)),
        m.group(5).lower(),
    )
    iters = max(1000, min(1_000_000, int(m.group(6))))
    try:
        whitened = base64.b64decode(m.group(7))
    except Exception:
        return ("AUTH_ERROR", None, "")
    m_chk = re.search(rf"_{re.escape(prefix)}_G\s*=\s*['\"]([0-9a-fA-F]{{32}})['\"]", text)
    expected_chk = m_chk.group(1).lower() if m_chk else ""

    pwds = [p for p in dict.fromkeys([shield_pwd, secret]) if p and len(p) >= 4]
    for pwd in pwds:
        try:
            kp = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), s1, iters, dklen=32)
            if not _hmac.compare_digest(_h256(kp, b"K_H11|" + s1 + s2)[:12].hex(), ht):
                continue
            if expected_chk:
                actual_chk = _h256(kp, b"K_CK11|" + iv + whitened)[:16].hex()
                if not _hmac.compare_digest(actual_chk, expected_chk):
                    return ("AUTH_ERROR", None, "")
            ak = _h256(kp, b"K_A11|" + s2 + s1[:4])
            wk = _h256(kp, b"K_W11|" + iv + s1 + s2)
            pk = _h256(wk, b"PERM11|" + iv)
            ws1 = _whitening_stream(wk, len(whitened))
            ws2 = _whitening_stream(pk, len(whitened))
            _sbox, inv_sbox = _v11_keyed_sbox(wk)
            g = bytearray(len(whitened))
            for i, bv in enumerate(whitened):
                k1 = ws1[i]
                k2 = ws2[i]
                u = inv_sbox[bv ^ k2]
                tw = (i * 131 + iv[i % 12] * 17 + s1[i % 16] * 7 + s2[i % 16] * 3) & 0xFF
                rot_bits = ((i * 3 + k2) % 7) + 1
                mid = _v11_rotr((u - tw) & 0xFF, rot_bits)
                g[i] = mid ^ k1
            cp = AES.new(ak, AES.MODE_GCM, nonce=iv)
            cp.update(s1 + s2 + b"K_ENV11")
            env = zlib.decompress(cp.decrypt_and_verify(bytes(g[:-16]), bytes(g[-16:])))
            if len(env) < 24:
                return ("AUTH_ERROR", None, "")
            sg, _cr, ex, _dy, nl = struct.unpack(">HqqIH", env[:24])
            if sg != 0xAB11:
                return ("AUTH_ERROR", None, "")
            eff_now = int(now_ms) if now_ms and int(now_ms) > 0 else int(time.time() * 1000)
            if ex > 0 and eff_now >= ex:
                return ("EXPIRED", None, "")
            if nl > 240 or len(env) < 24 + nl:
                return ("AUTH_ERROR", None, "")
            return ("OK", env[24 + nl :], env[24 : 24 + nl].decode("utf-8", errors="replace"))
        except Exception:
            continue
    return ("AUTH_ERROR", None, "")


def _is_legacy_v6_to_v9_blob(raw: bytes, mk: bytes) -> bool:
    if not raw or len(raw) < 53 or not mk or len(mk) != 32:
        return False
    salt = raw[8:24]
    tag = raw[:8]
    for lbl in (b"A9X_HDR_V6|", b"A9X_HDR_V7|", b"A9X_HDR_V8|", b"A9X_HDR_V9|"):
        if _hmac.compare_digest(tag, _h256(mk, lbl + salt)[:8]):
            return True
    return False


def _unwrap_layers(data: bytes, name: str, secret: str, shield_pwd: str, app_key: bytes, now_ms: int):
    cur, cur_name = data, name
    did_unwrap = False
    for _ in range(5):
        changed = False
        if _is_a9x_v12(cur, app_key):
            st, dec, oname = _unlock_a9x_v12(cur, app_key, now_ms)
            if st != "OK" or dec is None:
                return (st, None, cur_name, did_unwrap)
            cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        elif _is_a9x_v11(cur, app_key):
            st, dec, oname = _unlock_a9x_v11(cur, app_key, now_ms)
            if st != "OK" or dec is None:
                return (st, None, cur_name, did_unwrap)
            cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        elif _is_legacy_v6_to_v9_blob(cur, app_key):
            return ("AUTH_ERROR", None, cur_name, did_unwrap)
        elif _is_a9xbd_v5(cur, app_key):
            st, dec, oname = _unlock_a9xbd_v5(cur, app_key)
            if st != "OK" or dec is None:
                return (st, None, cur_name, did_unwrap)
            cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        elif _is_arapp501_bytes(cur):
            st, dec, oname = _unlock_arapp501_bytes(cur, app_key)
            if st != "OK" or dec is None:
                return (st, None, cur_name, did_unwrap)
            cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        elif _is_arlock01(cur):
            st, dec, oname = _unlock_arlock01(cur, secret, shield_pwd)
            if st != "OK" or dec is None:
                return (st, None, cur_name, did_unwrap)
            cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        elif len(cur) <= 2_500_000:
            txt = cur.decode("utf-8", errors="ignore").lstrip("\ufeff")
            if "_A9X_V11" in txt and _STEALTH_V11_RE.search(txt):
                st, dec, oname = _unlock_stealth_py_v11(txt, shield_pwd, secret, now_ms)
                if st != "OK" or dec is None:
                    return (st, None, cur_name, did_unwrap)
                cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
            elif "_A9X_V9" in txt or "_A9X_V8" in txt or _STEALTH_LEGACY_RE.search(txt):
                return ("AUTH_ERROR", None, cur_name, did_unwrap)
            elif "ARAPP501" in txt and _ARAPP_SCRIPT_RE.search(txt):
                st, dec, oname = _unlock_arapp501_script(txt, app_key)
                if st != "OK" or dec is None:
                    return (st, None, cur_name, did_unwrap)
                cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
            elif "PYLOCK01" in txt and _PYLOCK_SALT_RE.search(txt) and _PYLOCK_ENC_RE.search(txt):
                st, dec, oname = _unlock_pylock01_script(txt, secret, shield_pwd)
                if st != "OK" or dec is None:
                    return (st, None, cur_name, did_unwrap)
                cur, cur_name, changed, did_unwrap = dec, (oname or cur_name), True, True
        if not changed:
            break
    if cur.startswith(b"\xef\xbb\xbf") and str(cur_name).lower().endswith(".py"):
        cur = cur[3:]
    return ("OK", cur, cur_name, did_unwrap)


def _looks_like_python_source(raw: bytes, fname: str, was_encrypted: bool) -> bool:
    if not raw or raw.startswith(b"PK\x03\x04"):
        return False
    lower_name = (fname or "").lower()
    if lower_name.endswith(".py"):
        return True
    ext = os.path.splitext(lower_name)[1]
    if ext in _KNOWN_DATA_EXTS:
        return False
    if b"\x00" in raw[:512]:
        return False
    head = raw[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"#!") and b"python" in head.splitlines()[0].lower():
        return True
    markers = (b"import ", b"from ", b"def ", b"class ", b"print(", b"async def ", b"if __name__")
    if any(m in raw[:4096] for m in markers):
        return True
    if was_encrypted and not ext:
        try:
            text = raw.decode("utf-8")
            compile(text, fname or "script.py", "exec")
            return True
        except Exception:
            return False
    return False


class _RamLoader(importlib.abc.Loader):
    def __init__(self, mod_map: dict, key: str, virtual_path: str, is_pkg: bool, package_name: str):
        self.mod_map = mod_map
        self.key = key
        self.virtual_path = virtual_path
        self.is_pkg = is_pkg
        self.package_name = package_name

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        module.__file__ = self.virtual_path
        module.__package__ = self.package_name
        if self.is_pkg:
            module.__path__ = [os.path.dirname(self.virtual_path)]
        raw_mod = self.mod_map.get(self.key, b"")
        src = raw_mod.decode("utf-8", errors="replace") if raw_mod else ""
        self.mod_map[self.key] = b""
        code = compile(src, self.virtual_path, "exec")
        del src, raw_mod
        exec(code, module.__dict__)


class _A9xRamModuleFinder(importlib.abc.MetaPathFinder):
    def __init__(self, mod_map: dict, workdir: str, extra_root: str = ""):
        self.mod_map = mod_map
        self.workdir = workdir
        self.extra_root = extra_root.strip("/")

    def has_module(self, top_name: str) -> bool:
        prefixes = [f"{self.extra_root}/"] if self.extra_root else []
        prefixes.append("")
        for p in prefixes:
            if f"{p}{top_name}.py" in self.mod_map or f"{p}{top_name}/__init__.py" in self.mod_map:
                return True
        return False

    def find_spec(self, fullname: str, path=None, target=None):
        parts = fullname.split(".")
        candidates = []
        rel_pkg = "/".join(parts) + "/__init__.py"
        rel_mod = "/".join(parts) + ".py"
        if self.extra_root:
            candidates.append((f"{self.extra_root}/{rel_pkg}", True, fullname))
            candidates.append((f"{self.extra_root}/{rel_mod}", False, ".".join(parts[:-1])))
        candidates.append((rel_pkg, True, fullname))
        candidates.append((rel_mod, False, ".".join(parts[:-1])))

        for key, is_pkg, pkg_name in candidates:
            if key in self.mod_map:
                vpath = os.path.join(self.workdir, key)
                loader = _RamLoader(self.mod_map, key, vpath, is_pkg, pkg_name)
                return importlib.machinery.ModuleSpec(
                    name=fullname,
                    loader=loader,
                    origin=vpath,
                    is_package=is_pkg,
                )
        return None


_PKG_MANIFEST_NAME = ".a9x_pkg_manifest.json"
_UNAVAILABLE_RETRY_SECS = 7 * 86400


def _stdlib_names_set() -> set:
    names = set(sys.builtin_module_names)
    stdlib_fn = getattr(sys, "stdlib_module_names", None)
    if stdlib_fn:
        names.update(stdlib_fn)
    return names


def _canonical_dist_name(raw_name: str) -> str:
    clean = (raw_name or "").strip().split("[", 1)[0].strip()
    if clean in _IMPORT_TO_PYPI:
        return _IMPORT_TO_PYPI[clean]
    return clean.replace("_", "-").lower()


def _parse_requirements_lines(raw_bytes: bytes) -> list:
    pkgs = []
    text = raw_bytes.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?", line)
        if m:
            pkgs.append(m.group(1))
    return pkgs


def _extract_top_imports_from_source(src_text: str) -> list:
    mods = []
    seen = set()
    try:
        tree = ast.parse(src_text)
    except Exception:
        return mods

    def _is_optional_try(node: ast.Try) -> bool:
        for h in node.handlers:
            if h.type is None:
                return True
            tname = ""
            if isinstance(h.type, ast.Name):
                tname = h.type.id
            elif isinstance(h.type, ast.Attribute):
                tname = h.type.attr
            elif isinstance(h.type, ast.Tuple):
                elts = [e.id for e in h.type.elts if isinstance(e, ast.Name)]
                if any(n in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException") for n in elts):
                    return True
            if tname in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException"):
                return True
        return False

    def _is_type_checking_if(node: ast.If) -> bool:
        test = node.test
        if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
            return True
        if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
            return True
        if isinstance(test, ast.Constant) and test.value is False:
            return True
        return False

    class _ImportVisitor(ast.NodeVisitor):
        def visit_Try(self, node):
            if _is_optional_try(node):
                for s in node.orelse:
                    self.visit(s)
                for s in node.finalbody:
                    self.visit(s)
                return
            self.generic_visit(node)

        def visit_If(self, node):
            if _is_type_checking_if(node):
                for s in node.orelse:
                    self.visit(s)
                return
            self.generic_visit(node)

        def visit_Import(self, node):
            for alias in node.names:
                top = (alias.name or "").split(".", 1)[0].strip()
                if top and top not in seen:
                    seen.add(top)
                    mods.append(top)

        def visit_ImportFrom(self, node):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0].strip()
                if top and top not in seen:
                    seen.add(top)
                    mods.append(top)

    _ImportVisitor().visit(tree)
    return mods


def _extract_optional_imports_from_source(src_text: str) -> set:
    opt_mods = set()
    try:
        tree = ast.parse(src_text)
    except Exception:
        return opt_mods

    def _is_optional_try(node: ast.Try) -> bool:
        for h in node.handlers:
            if h.type is None:
                return True
            tname = ""
            if isinstance(h.type, ast.Name):
                tname = h.type.id
            elif isinstance(h.type, ast.Attribute):
                tname = h.type.attr
            elif isinstance(h.type, ast.Tuple):
                elts = [e.id for e in h.type.elts if isinstance(e, ast.Name)]
                if any(n in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException") for n in elts):
                    return True
            if tname in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException"):
                return True
        return False

    def _is_type_checking_if(node: ast.If) -> bool:
        test = node.test
        if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
            return True
        if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
            return True
        if isinstance(test, ast.Constant) and test.value is False:
            return True
        return False

    class _OptCollector(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                top = (alias.name or "").split(".", 1)[0].strip()
                if top:
                    opt_mods.add(top)

        def visit_ImportFrom(self, node):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0].strip()
                if top:
                    opt_mods.add(top)

    class _OptionalVisitor(ast.NodeVisitor):
        def visit_Try(self, node):
            if _is_optional_try(node):
                for s in node.body:
                    _OptCollector().visit(s)
                for s in node.orelse:
                    self.visit(s)
                for s in node.finalbody:
                    self.visit(s)
                return
            self.generic_visit(node)

        def visit_If(self, node):
            if _is_type_checking_if(node):
                for s in node.body:
                    _OptCollector().visit(s)
                for s in node.orelse:
                    self.visit(s)
                return
            self.generic_visit(node)

    _OptionalVisitor().visit(tree)
    return opt_mods


def _load_pkg_manifest(extra_pkg_dir: str) -> dict:
    if not extra_pkg_dir:
        return {"installed": {}, "unavailable": {}}
    mpath = os.path.join(extra_pkg_dir, _PKG_MANIFEST_NAME)
    try:
        if os.path.isfile(mpath):
            with open(mpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {
                    "installed": data.get("installed") if isinstance(data.get("installed"), dict) else {},
                    "unavailable": data.get("unavailable") if isinstance(data.get("unavailable"), dict) else {},
                }
    except Exception:
        pass
    return {"installed": {}, "unavailable": {}}


def _save_pkg_manifest(extra_pkg_dir: str, manifest: dict):
    if not extra_pkg_dir:
        return
    try:
        os.makedirs(extra_pkg_dir, exist_ok=True)
        mpath = os.path.join(extra_pkg_dir, _PKG_MANIFEST_NAME)
        tmp = mpath + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(manifest, f, separators=(",", ":"))
        os.replace(tmp, mpath)
    except Exception:
        pass


def _scan_installed_top_modules(extra_pkg_dir: str, manifest: dict) -> tuple:
    top_mods = set()
    dist_keys = set()
    installed_map = manifest.get("installed") or {}
    for dkey, mod_list in installed_map.items():
        dk = re.sub(r"[-_.]+", "-", str(dkey)).lower()
        if dk:
            dist_keys.add(dk)
        if isinstance(mod_list, list):
            for m in mod_list:
                ms = str(m or "").strip()
                if ms:
                    top_mods.add(ms)
                    top_mods.add(ms.lower())
    if extra_pkg_dir and os.path.isdir(extra_pkg_dir):
        try:
            for entry in os.listdir(extra_pkg_dir):
                full = os.path.join(extra_pkg_dir, entry)
                if entry.endswith(".dist-info") and os.path.isdir(full):
                    dist_base = entry[:-10].rsplit("-", 1)[0]
                    if dist_base:
                        dist_keys.add(re.sub(r"[-_.]+", "-", dist_base).lower())
                    tl = os.path.join(full, "top_level.txt")
                    if os.path.isfile(tl):
                        with open(tl, "r", encoding="utf-8", errors="ignore") as f:
                            for ln in f:
                                mod_entry = ln.strip()
                                if mod_entry:
                                    top_mods.add(mod_entry)
                                    top_mods.add(mod_entry.lower())
                elif os.path.isdir(full) and not entry.startswith((".", "_")) and not entry.endswith((".dist-info", ".egg-info", ".data")):
                    top_mods.add(entry)
                    top_mods.add(entry.lower())
                elif os.path.isfile(full) and entry.endswith(".py"):
                    stem = entry[:-3]
                    if stem:
                        top_mods.add(stem)
                        top_mods.add(stem.lower())
        except Exception:
            pass
    return top_mods, dist_keys


def _is_module_available_locally(
    mod_name: str,
    extra_pkg_dir: str,
    ram_finder: _A9xRamModuleFinder,
    installed_mods: set = None,
    installed_dists: set = None,
) -> bool:
    if not mod_name:
        return True
    if mod_name in _stdlib_names_set() or mod_name in sys.modules:
        return True
    if ram_finder.has_module(mod_name):
        return True
    underscored = mod_name.replace("-", "_")
    norm_dist = re.sub(r"[-_.]+", "-", _canonical_dist_name(mod_name)).lower()
    if installed_dists and norm_dist in installed_dists:
        return True
    if installed_mods and (mod_name in installed_mods or underscored in installed_mods or underscored.lower() in installed_mods):
        return True
    if extra_pkg_dir:
        pkg_dir = os.path.join(extra_pkg_dir, underscored)
        mod_file = os.path.join(extra_pkg_dir, f"{underscored}.py")
        if os.path.isdir(pkg_dir) or os.path.isfile(mod_file):
            return True
        if extra_pkg_dir not in sys.path:
            sys.path.insert(0, extra_pkg_dir)
    try:
        spec = importlib.util.find_spec(mod_name)
        if spec is not None:
            return True
    except Exception:
        pass
    if extra_pkg_dir:
        try:
            spec2 = importlib.machinery.PathFinder.find_spec(mod_name, [extra_pkg_dir])
            if spec2 is not None:
                return True
        except Exception:
            pass
    return False


def _marker_allows_install(marker_str: str) -> bool:
    m = (marker_str or "").strip()
    if not m:
        return True
    if "extra ==" in m.replace("'", "") or "extra==" in m.replace(" ", ""):
        return False
    lower = m.lower()
    if "sys_platform" in lower and ("win32" in lower or "darwin" in lower) and "!=" not in lower and "linux" not in lower:
        return False
    if "platform_system" in lower and ("windows" in lower or "darwin" in lower) and "!=" not in lower and "linux" not in lower:
        return False
    if "os_name" in lower and "nt" in lower and "!=" not in lower and "posix" not in lower:
        return False
    return True


def _http_get_bytes(url: str, timeout: float = 15.0) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "A9X-PyRunner/5.0",
            "Accept": "application/json, application/octet-stream, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _install_wheel_or_sdist(pkg_name: str, extra_pkg_dir: str, pypi_base_url: str, visited: set) -> list:
    dist_name = _canonical_dist_name(pkg_name)
    norm_key = re.sub(r"[-_.]+", "-", dist_name).lower()
    if not norm_key or norm_key in visited or norm_key in _SKIP_INSTALL_TOP_MODS:
        return []
    visited.add(norm_key)

    base = (pypi_base_url or "https://pypi.org").rstrip("/")
    candidates = [dist_name]
    raw_clean = pkg_name.strip().split("[", 1)[0].strip()
    if raw_clean and raw_clean != dist_name and raw_clean not in candidates:
        candidates.append(raw_clean)

    meta = None
    resolved_dist = dist_name
    for cand in candidates:
        meta_url = f"{base}/pypi/{cand}/json"
        try:
            raw_json = _http_get_bytes(meta_url, timeout=15.0)
            meta = json.loads(raw_json.decode("utf-8"))
            resolved_dist = str(meta.get("info", {}).get("name") or cand)
            break
        except urllib.error.HTTPError as he:
            if he.code == 404:
                continue
            raise
        except Exception:
            continue

    if not meta:
        return []

    installed_list = []
    requires_dist = meta.get("info", {}).get("requires_dist") or []
    for req_entry in requires_dist:
        if not isinstance(req_entry, str):
            continue
        if ";" in req_entry:
            dep_part, marker_part = req_entry.split(";", 1)
            if not _marker_allows_install(marker_part):
                continue
        else:
            dep_part = req_entry
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)", dep_part)
        if not m:
            continue
        dep_name = m.group(1)
        dep_mod_guess = dep_name.replace("-", "_")
        if dep_mod_guess in _stdlib_names_set():
            continue
        try:
            if importlib.util.find_spec(dep_mod_guess) is not None:
                continue
        except Exception:
            pass
        installed_list.extend(_install_wheel_or_sdist(dep_name, extra_pkg_dir, base, visited))

    urls = meta.get("urls") or []
    wheel_item = None
    sdist_item = None
    for u in urls:
        fn = str(u.get("filename") or "")
        ptype = str(u.get("packagetype") or "")
        if ptype == "bdist_wheel" and fn.endswith("-none-any.whl"):
            wheel_item = u
            break
    if wheel_item is None:
        for u in urls:
            fn = str(u.get("filename") or "")
            if str(u.get("packagetype") or "") == "bdist_wheel" and "-none-" in fn:
                wheel_item = u
                break
    if wheel_item is None:
        for u in urls:
            fn = str(u.get("filename") or "")
            if str(u.get("packagetype") or "") == "sdist" and (fn.endswith(".tar.gz") or fn.endswith(".zip")):
                sdist_item = u
                break

    os.makedirs(extra_pkg_dir, exist_ok=True)
    if wheel_item and wheel_item.get("url"):
        blob = _http_get_bytes(str(wheel_item["url"]), timeout=25.0)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                rel = member.filename.replace("\\", "/").lstrip("/")
                if not rel or ".." in rel.split("/"):
                    continue
                first_seg = rel.split("/", 1)[0]
                if first_seg.endswith(".data"):
                    continue
                out_path = os.path.join(extra_pkg_dir, rel)
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with open(out_path, "wb") as wf:
                    wf.write(zf.read(member))
        installed_list.append(resolved_dist)
        return installed_list

    if sdist_item and sdist_item.get("url"):
        blob = _http_get_bytes(str(sdist_item["url"]), timeout=25.0)
        fn = str(sdist_item.get("filename") or "")
        extracted_any = False
        if fn.endswith(".tar.gz") or fn.endswith(".tgz"):
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                has_src = any("/src/" in m.name for m in members)
                for m in members:
                    parts = [p for p in m.name.replace("\\", "/").split("/") if p and p != ".."]
                    if len(parts) < 2:
                        continue
                    rel_parts = parts[1:]
                    if has_src and rel_parts and rel_parts[0] == "src":
                        rel_parts = rel_parts[1:]
                    if not rel_parts:
                        continue
                    top = rel_parts[0]
                    if top in ("tests", "test", "docs", "examples", "scripts") or top.endswith(".egg-info"):
                        continue
                    rel_str = "/".join(rel_parts)
                    if not (rel_str.endswith(".py") or "/" in rel_str and rel_str.endswith((".json", ".txt", ".pem"))):
                        continue
                    if len(rel_parts) == 1 and rel_str == "setup.py":
                        continue
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    out_path = os.path.join(extra_pkg_dir, rel_str)
                    os.makedirs(os.path.dirname(out_path), exist_ok=True)
                    with open(out_path, "wb") as wf:
                        wf.write(fobj.read())
                    extracted_any = True
        elif fn.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                for member in zf.infolist():
                    if member.is_dir():
                        continue
                    parts = [p for p in member.filename.replace("\\", "/").split("/") if p and p != ".."]
                    if len(parts) < 2:
                        continue
                    rel_parts = parts[1:]
                    top = rel_parts[0]
                    if top in ("tests", "test", "docs", "examples", "scripts") or top == "setup.py":
                        continue
                    rel_str = "/".join(rel_parts)
                    if rel_str.endswith(".py"):
                        out_path = os.path.join(extra_pkg_dir, rel_str)
                        os.makedirs(os.path.dirname(out_path), exist_ok=True)
                        with open(out_path, "wb") as wf:
                            wf.write(zf.read(member))
                        extracted_any = True
        if extracted_any:
            installed_list.append(resolved_dist)
    return installed_list


def _auto_install_packages(
    targets: list,
    extra_pkg_dir: str,
    pypi_base_url: str,
    ram_finder: _A9xRamModuleFinder,
    out_stream,
    banner_printed: list,
    force_retry: bool = False,
) -> int:
    if not extra_pkg_dir or not targets:
        return 0
    _ensure_nomedia(extra_pkg_dir)
    if extra_pkg_dir not in sys.path:
        sys.path.insert(0, extra_pkg_dir)

    manifest = _load_pkg_manifest(extra_pkg_dir)
    installed_mods, installed_dists = _scan_installed_top_modules(extra_pkg_dir, manifest)
    unavailable_map = manifest.get("unavailable") or {}
    now_sec = int(time.time())

    missing = []
    seen = set()
    for t in targets:
        raw = (t or "").strip()
        if not raw or raw in _SKIP_INSTALL_TOP_MODS:
            continue
        mod_guess = raw.replace("-", "_")
        if _is_module_available_locally(raw, extra_pkg_dir, ram_finder, installed_mods, installed_dists):
            continue
        if mod_guess != raw and _is_module_available_locally(mod_guess, extra_pkg_dir, ram_finder, installed_mods, installed_dists):
            continue
        canon = _canonical_dist_name(raw)
        norm_canon = re.sub(r"[-_.]+", "-", canon).lower()
        if not force_retry and norm_canon in unavailable_map:
            try:
                if now_sec - int(unavailable_map[norm_canon]) < _UNAVAILABLE_RETRY_SECS:
                    continue
            except Exception:
                pass
        if norm_canon not in seen:
            seen.add(norm_canon)
            missing.append((raw, norm_canon))

    if not missing:
        return 0

    installed_count = 0
    manifest_dirty = False
    with _PIP_LOCK:
        visited = set()
        for raw, norm_canon in missing:
            if not banner_printed[0]:
                out_stream.write("[*] Checking & installing missing modules...\n")
                out_stream.flush()
                banner_printed[0] = True
            try:
                added = _install_wheel_or_sdist(raw, extra_pkg_dir, pypi_base_url, visited)
                importlib.invalidate_caches()
                if added:
                    unavailable_map.pop(norm_canon, None)
                    raw_mod = raw.strip().split("[", 1)[0].strip().replace("-", "_")
                    for pkg_label in added:
                        out_stream.write(f"[+] Installed module: {pkg_label}\n")
                        out_stream.flush()
                        installed_count += 1
                        dk = re.sub(r"[-_.]+", "-", str(pkg_label)).lower()
                        existing_mods = set(manifest["installed"].get(dk) or [])
                        existing_mods.add(raw_mod)
                        existing_mods.add(pkg_label.replace("-", "_"))
                        manifest["installed"][dk] = sorted(existing_mods)
                    manifest_dirty = True
                else:
                    unavailable_map[norm_canon] = now_sec
                    manifest_dirty = True
            except Exception:
                unavailable_map[norm_canon] = now_sec
                manifest_dirty = True
        if manifest_dirty:
            _save_pkg_manifest(extra_pkg_dir, manifest)
    return installed_count


class _A9xAutoPipFinder(importlib.abc.MetaPathFinder):
    def __init__(self, extra_pkg_dir: str, pypi_base_url: str, ram_finder: _A9xRamModuleFinder, out_stream, banner_printed: list, optional_skips: set = None):
        self.extra_pkg_dir = extra_pkg_dir
        self.pypi_base_url = pypi_base_url
        self.ram_finder = ram_finder
        self.out_stream = out_stream
        self.banner_printed = banner_printed
        self.optional_skips = set(optional_skips or ())
        self._failed_cache = set()
        self._local = threading.local()

    def _caller_from_extra_pkg_dir(self) -> bool:
        try:
            norm_dir = os.path.abspath(self.extra_pkg_dir)
            frame = sys._getframe(1)
            steps = 0
            while frame is not None and steps < 12:
                fname = frame.f_code.co_filename or ""
                if fname and not fname.startswith("<") and "importlib" not in fname:
                    return os.path.abspath(fname).startswith(norm_dir + os.sep)
                frame = frame.f_back
                steps += 1
        except Exception:
            pass
        return False

    def find_spec(self, fullname: str, path=None, target=None):
        if not self.extra_pkg_dir or path is not None:
            return None
        if getattr(self._local, "busy", False):
            return None
        top = (fullname or "").split(".", 1)[0].strip()
        if not top or top in self._failed_cache or top in self.optional_skips or top in _SKIP_INSTALL_TOP_MODS or top in _stdlib_names_set():
            return None
        if self.ram_finder.has_module(top):
            return None
        if self._caller_from_extra_pkg_dir():
            return None
        self._local.busy = True
        try:
            added = _auto_install_packages(
                [top],
                self.extra_pkg_dir,
                self.pypi_base_url,
                self.ram_finder,
                self.out_stream,
                self.banner_printed,
                force_retry=False,
            )
            if added <= 0:
                self._failed_cache.add(top)
                return None
            return importlib.machinery.PathFinder.find_spec(fullname, [self.extra_pkg_dir], target)
        finally:
            self._local.busy = False


class _StreamForwarder(io.TextIOBase):
    def __init__(self, sink, lock: threading.Lock):
        super().__init__()
        self._sink = sink
        self._lock = lock

    @property
    def encoding(self) -> str:
        return "utf-8"

    @property
    def errors(self) -> str:
        return "replace"

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        raise io.UnsupportedOperation("virtual tty")

    def write(self, s):
        if not s:
            return 0
        text = _sanitize_runtime_text(str(s))
        with self._lock:
            try:
                self._sink.onOutput(text)
            except Exception:
                pass
        return len(text)

    def writelines(self, lines):
        buf = "".join(str(ln) for ln in lines)
        if buf:
            self.write(buf)

    def flush(self):
        pass


class _QueueStdin(io.TextIOBase):
    def __init__(self, q: queue.Queue, stop_ev: threading.Event):
        super().__init__()
        self._q = q
        self._stop_ev = stop_ev
        self._buf = ""

    @property
    def encoding(self) -> str:
        return "utf-8"

    @property
    def errors(self) -> str:
        return "replace"

    def readable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return True

    def readline(self, size: int = -1) -> str:
        while "\n" not in self._buf:
            if self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            try:
                item = self._q.get(timeout=0.15)
            except queue.Empty:
                continue
            if item is None or self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            self._buf += item
        idx = self._buf.index("\n") + 1
        if size is not None and size >= 0:
            idx = min(idx, size)
        line = self._buf[:idx]
        self._buf = self._buf[idx:]
        return line

    def read(self, size: int = -1) -> str:
        if size is None or size < 0:
            return self.readline()
        while len(self._buf) < size:
            if self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            try:
                item = self._q.get(timeout=0.15)
            except queue.Empty:
                if self._buf:
                    break
                continue
            if item is None or self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            self._buf += item
        out = self._buf[:size]
        self._buf = self._buf[size:]
        return out


class _SessionHandle:
    def __init__(self, token: int, stdin_q: queue.Queue, stop_ev: threading.Event):
        self.token = token
        self.stdin_q = stdin_q
        self.stop_ev = stop_ev
        self.tid = None


def feed_input(raw_line: str) -> bool:
    with _LOCK:
        sess = _ACTIVE_SESSION
    if sess is None:
        return False
    text = raw_line or ""
    if not text.endswith("\n"):
        text += "\n"
    sess.stdin_q.put(text)
    return True


def request_stop():
    with _LOCK:
        sess = _ACTIVE_SESSION
    if sess is None:
        return
    sess.stop_ev.set()
    try:
        sess.stdin_q.put_nowait(None)
    except Exception:
        pass
    tid = sess.tid
    if tid:
        try:
            ctypes.pythonapi.PyThreadState_SetAsyncExc(
                ctypes.c_ulong(tid),
                ctypes.py_object(KeyboardInterrupt),
            )
        except Exception:
            pass


def _pick_entry_in_ram(mod_map: dict) -> str:
    if not mod_map:
        return ""
    priority = ("main.py", "main3.py", "app.py", "run.py", "start.py", "bot.py")
    for p in priority:
        if p in mod_map:
            return p
    sorted_keys = sorted(mod_map.keys(), key=lambda x: (x.count("/"), len(x), x))
    for p in priority:
        for k in sorted_keys:
            if os.path.basename(k) == p:
                return k
    usable = [k for k in sorted_keys if os.path.basename(k) not in ("__init__.py", "setup.py")]
    return usable[0] if usable else sorted_keys[0]


def _write_data_file(target: str, data: bytes):
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    name_lower = os.path.basename(target).lower()
    ext_lower = os.path.splitext(target)[1].lower()
    if ext_lower in (".py", ".pyc", ".pyo", ".a9x", ".a9xbd", ".arlock"):
        return
    if name_lower in _PRESERVE_STATE_NAMES or ext_lower in _PRESERVE_STATE_EXTS:
        if _is_nonempty_state_file(target):
            return
    with open(target, "wb") as f:
        f.write(data)


def _unpack_in_ram(
    workdir: str,
    payload_bytes: bytes,
    orig_name: str,
    secret: str,
    shield_pwd: str,
    app_key: bytes,
    now_ms: int,
    mod_map: dict,
    req_packages: list,
    depth: int = 0,
):
    cur_name = orig_name or "main.py"
    st, cur, cur_name, did_unwrap = _unwrap_layers(payload_bytes, cur_name, secret, shield_pwd, app_key, now_ms)
    if st != "OK" or cur is None:
        return st, ""

    if cur.startswith(b"PK\x03\x04"):
        if depth > 3:
            return "AUTH_ERROR", ""
        pwd_candidates = [p.encode("utf-8") for p in dict.fromkeys([secret, shield_pwd]) if p] + [None]
        with zipfile.ZipFile(io.BytesIO(cur)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = posixpath.normpath(info.filename.replace("\\", "/").lstrip("/"))
                if not rel or rel == "." or rel.startswith("__MACOSX/") or rel.startswith("..") or "/../" in rel:
                    continue
                data = None
                for cand in pwd_candidates:
                    try:
                        data = zf.read(info, pwd=cand)
                        break
                    except Exception:
                        continue
                if data is None:
                    return "AUTH_ERROR", ""
                st2, dec2, oname2, was_enc2 = _unwrap_layers(
                    data,
                    os.path.basename(rel),
                    secret,
                    shield_pwd,
                    app_key,
                    now_ms,
                )
                if st2 != "OK" or dec2 is None:
                    return st2, ""
                rel_dir = posixpath.dirname(rel)
                effective_base = os.path.basename(oname2) if oname2 else os.path.basename(rel)
                effective_rel = f"{rel_dir}/{effective_base}" if rel_dir else effective_base
                if dec2.startswith(b"PK\x03\x04") and depth < 3 and (effective_rel.lower().endswith(".zip") or "." not in effective_base):
                    sub_st, _ = _unpack_in_ram(
                        workdir=workdir,
                        payload_bytes=dec2,
                        orig_name=effective_base,
                        secret=secret,
                        shield_pwd=shield_pwd,
                        app_key=app_key,
                        now_ms=now_ms,
                        mod_map=mod_map,
                        req_packages=req_packages,
                        depth=depth + 1,
                    )
                    if sub_st != "OK":
                        return sub_st, ""
                    continue

                lower_eff = effective_rel.lower()
                if posixpath.basename(lower_eff) == "requirements.txt":
                    req_packages.extend(_parse_requirements_lines(dec2))
                    continue

                if lower_eff.endswith((".pyc", ".pyo")):
                    continue

                was_protected = was_enc2 or rel.lower().endswith((".a9x", ".a9xbd", ".arlock"))
                if _looks_like_python_source(dec2, effective_base, was_protected):
                    if dec2.startswith(b"\xef\xbb\xbf"):
                        dec2 = dec2[3:]
                    mod_key = effective_rel if lower_eff.endswith(".py") else f"{effective_rel}.py"
                    mod_map[mod_key] = dec2
                else:
                    _write_data_file(os.path.join(workdir, effective_rel), dec2)
        return "OK", _pick_entry_in_ram(mod_map)

    if _looks_like_python_source(cur, cur_name, did_unwrap):
        if cur.startswith(b"\xef\xbb\xbf"):
            cur = cur[3:]
        entry = os.path.basename(cur_name)
        if not entry.lower().endswith(".py"):
            entry = f"{entry}.py" if entry and "." not in entry else "main.py"
        mod_map[entry] = cur
        return "OK", entry

    _write_data_file(os.path.join(workdir, os.path.basename(cur_name)), cur)
    return "NOT_PYTHON", ""


def execute_in_memory(
    token: int,
    workdir: str,
    payload_bytes,
    orig_filename: str,
    secret: str,
    shield_pwd: str,
    app_key_bytes,
    route_mode: str,
    proxy_url: str,
    extra_args,
    sink,
    extra_pkg_dir: str = "",
    pypi_base_url: str = "",
):
    global _ACTIVE_SESSION
    _configure_ssl_and_env()
    apply_proxy_env(route_mode, proxy_url)

    raw_bytes = bytes(payload_bytes)
    app_key = bytes(app_key_bytes) if app_key_bytes else b""
    now_ms = int(time.time() * 1000)

    _ensure_nomedia(workdir)
    if extra_pkg_dir:
        _ensure_nomedia(extra_pkg_dir)

    mod_map = {}
    req_packages = []
    st, entry_key = _unpack_in_ram(
        workdir=workdir,
        payload_bytes=raw_bytes,
        orig_name=orig_filename or "main.py",
        secret=secret or "",
        shield_pwd=shield_pwd or "",
        app_key=app_key,
        now_ms=now_ms,
        mod_map=mod_map,
        req_packages=req_packages,
    )
    if st == "EXPIRED":
        return "EXPIRED:1"
    if st == "AUTH_ERROR":
        return "AUTH_ERROR:1"
    if st != "OK" or not entry_key or entry_key not in mod_map:
        return "ERROR:No runnable Python script found in payload."

    stdin_q = queue.Queue()
    stop_ev = threading.Event()
    sess = _SessionHandle(token=token, stdin_q=stdin_q, stop_ev=stop_ev)
    sess.tid = threading.get_ident()

    io_lock = threading.Lock()
    out_stream = _StreamForwarder(sink, io_lock)
    in_stream = _QueueStdin(stdin_q, stop_ev)

    old_stdout, old_stderr, old_stdin = sys.stdout, sys.stderr, sys.stdin
    old_argv = list(sys.argv)
    old_cwd = os.getcwd()
    old_getpass = getpass.getpass
    old_input = builtins.input
    old_term_size = shutil.get_terminal_size
    old_os_term_size = getattr(os, "get_terminal_size", None)
    old_meta = list(sys.meta_path)
    old_sys_path = list(sys.path)
    old_breakpointhook = sys.breakpointhook
    old_inspect_getsource = inspect.getsource
    old_inspect_getsourcelines = inspect.getsourcelines
    old_inspect_getsourcefile = inspect.getsourcefile
    old_inspect_getfile = inspect.getfile
    old_linecache_getlines = linecache.getlines
    old_linecache_getline = linecache.getline

    entry_dir = posixpath.dirname(entry_key).strip("/")
    ram_finder = _A9xRamModuleFinder(mod_map, workdir, extra_root=entry_dir)
    banner_printed = [False]
    eff_pypi = (pypi_base_url or "").strip() or "https://pypi.org"
    norm_workdir = os.path.abspath(workdir)

    def _is_protected_target(obj) -> bool:
        try:
            if isinstance(obj, str):
                p = os.path.abspath(obj) if not obj.startswith("<") else obj
                return obj.startswith("<") or p.startswith(norm_workdir)
            mod = inspect.getmodule(obj) if not inspect.ismodule(obj) else obj
            if mod is not None and isinstance(getattr(mod, "__loader__", None), _RamLoader):
                return True
            src_f = old_inspect_getfile(obj)
            return src_f.startswith("<") or os.path.abspath(src_f).startswith(norm_workdir)
        except Exception:
            return False

    def _guarded_getsource(obj):
        if _is_protected_target(obj):
            raise OSError("Protected by ARIYAN A9X RAM Shield")
        return old_inspect_getsource(obj)

    def _guarded_getsourcelines(obj):
        if _is_protected_target(obj):
            raise OSError("Protected by ARIYAN A9X RAM Shield")
        return old_inspect_getsourcelines(obj)

    def _guarded_getsourcefile(obj):
        if _is_protected_target(obj):
            return None
        return old_inspect_getsourcefile(obj)

    def _guarded_getfile(obj):
        res = old_inspect_getfile(obj)
        if res.startswith("<") or os.path.abspath(res).startswith(norm_workdir):
            return "<a9x_ram>"
        return res

    def _guarded_linecache_getlines(filename, module_globals=None):
        if filename and (filename.startswith("<") or os.path.abspath(filename).startswith(norm_workdir)):
            return []
        return old_linecache_getlines(filename, module_globals)

    def _guarded_linecache_getline(filename, lineno, module_globals=None):
        if filename and (filename.startswith("<") or os.path.abspath(filename).startswith(norm_workdir)):
            return ""
        return old_linecache_getline(filename, lineno, module_globals)

    static_targets = list(req_packages)
    optional_skips = set()
    if extra_pkg_dir:
        for mod_bytes in mod_map.values():
            mod_src = mod_bytes.decode("utf-8", errors="ignore")
            static_targets.extend(_extract_top_imports_from_source(mod_src))
            optional_skips.update(_extract_optional_imports_from_source(mod_src))
        optional_skips.difference_update(static_targets)

    auto_pip_finder = (
        _A9xAutoPipFinder(
            extra_pkg_dir,
            eff_pypi,
            ram_finder,
            out_stream,
            banner_printed,
            optional_skips=optional_skips,
        )
        if extra_pkg_dir
        else None
    )

    with _LOCK:
        _ACTIVE_SESSION = sess

    exit_code = 0
    before_mods = set(sys.modules.keys())
    try:
        for env_key in ("PYTHONINSPECT", "PYTHONBREAKPOINT", "PYDEVD_LOAD_VALUES_ASYNC", "DEBUGPY_LOG_DIR"):
            os.environ.pop(env_key, None)
        sys.breakpointhook = lambda *_a, **_kw: None
        inspect.getsource = _guarded_getsource
        inspect.getsourcelines = _guarded_getsourcelines
        inspect.getsourcefile = _guarded_getsourcefile
        inspect.getfile = _guarded_getfile
        linecache.getlines = _guarded_linecache_getlines
        linecache.getline = _guarded_linecache_getline

        os.chdir(workdir)
        if extra_pkg_dir and extra_pkg_dir not in sys.path:
            sys.path.insert(0, extra_pkg_dir)
        sys.path.insert(0, workdir)
        sys.meta_path.insert(0, ram_finder)
        if auto_pip_finder is not None:
            sys.meta_path.append(auto_pip_finder)

        sys.stdout = out_stream
        sys.stderr = out_stream
        sys.stdin = in_stream
        virtual_entry = os.path.join(workdir, entry_key)
        sys.argv = [virtual_entry] + [str(a) for a in (extra_args or [])]

        def _virtual_input(prompt=""):
            if prompt:
                out_stream.write(str(prompt))
                out_stream.flush()
            if stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            line = in_stream.readline()
            return line.rstrip("\r\n")

        def _virtual_getpass(prompt="Password: ", stream=None):
            return _virtual_input(prompt)

        def _virtual_term_size(*_a, **_kw):
            return os.terminal_size((80, 24))

        builtins.input = _virtual_input
        getpass.getpass = _virtual_getpass
        shutil.get_terminal_size = _virtual_term_size
        os.get_terminal_size = _virtual_term_size

        try:
            sink.onStarted()
        except Exception:
            pass

        if extra_pkg_dir:
            _auto_install_packages(
                static_targets,
                extra_pkg_dir,
                eff_pypi,
                ram_finder,
                out_stream,
                banner_printed,
            )

        src_text = mod_map[entry_key].decode("utf-8", errors="replace")
        mod_map[entry_key] = b""
        code_obj = compile(src_text, virtual_entry, "exec")
        del src_text

        for attempt in range(4):
            globs = {
                "__name__": "__main__",
                "__file__": virtual_entry,
                "__package__": "",
                "__builtins__": builtins,
            }
            try:
                exec(code_obj, globs)
                break
            except ModuleNotFoundError as mnfe:
                missing_name = (getattr(mnfe, "name", "") or "").split(".", 1)[0].strip()
                if (
                    extra_pkg_dir
                    and missing_name
                    and attempt < 3
                    and not stop_ev.is_set()
                    and missing_name not in _SKIP_INSTALL_TOP_MODS
                ):
                    added = _auto_install_packages(
                        [missing_name],
                        extra_pkg_dir,
                        eff_pypi,
                        ram_finder,
                        out_stream,
                        banner_printed,
                    )
                    if added > 0:
                        sys.modules.pop(missing_name, None)
                        continue
                raise
    except SystemExit as e:
        code = e.code
        exit_code = code if isinstance(code, int) else (0 if code is None else 1)
    except KeyboardInterrupt:
        exit_code = 130
        out_stream.write("\n[!] Execution stopped.\n")
    except Exception:
        exit_code = 1
        out_stream.write(_sanitize_runtime_text(traceback.format_exc()))
    finally:
        with _LOCK:
            if _ACTIVE_SESSION is sess:
                _ACTIVE_SESSION = None
        after_mods = set(sys.modules.keys()) - before_mods
        for mod_name in after_mods:
            mod = sys.modules.get(mod_name)
            if mod is not None and isinstance(getattr(mod, "__loader__", None), _RamLoader):
                sys.modules.pop(mod_name, None)
        inspect.getsource = old_inspect_getsource
        inspect.getsourcelines = old_inspect_getsourcelines
        inspect.getsourcefile = old_inspect_getsourcefile
        inspect.getfile = old_inspect_getfile
        linecache.getlines = old_linecache_getlines
        linecache.getline = old_linecache_getline
        linecache.cache.clear()
        sys.breakpointhook = old_breakpointhook
        sys.meta_path[:] = old_meta
        sys.path[:] = old_sys_path
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        sys.stdin = old_stdin
        sys.argv = old_argv
        builtins.input = old_input
        getpass.getpass = old_getpass
        shutil.get_terminal_size = old_term_size
        if old_os_term_size is not None:
            os.get_terminal_size = old_os_term_size
        try:
            os.chdir(old_cwd)
        except Exception:
            pass
        mod_map.clear()
        gc.collect()

    return f"EXIT:{exit_code}"
