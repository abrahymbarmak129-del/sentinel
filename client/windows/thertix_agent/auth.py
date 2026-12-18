"""Supabase sign-in and session handling.

Flow:
  email + password  ->  POST {base}/auth/v1/token?grant_type=password
                    ->  { access_token (JWT), refresh_token, expires_in, user }
  the access token goes in `Authorization: Bearer ...`
  the publishable key goes in `apikey`

Only the refresh token is kept on disk, encrypted with Windows DPAPI for the
current user. The password is used once, in memory, and never stored, logged or
echoed back by the local UI.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from . import config as config_mod

IS_WINDOWS = sys.platform.startswith("win")


# --------------------------------------------------------------------- DPAPI
def _dpapi_protect(data: bytes) -> Optional[bytes]:  # pragma: no cover - Windows only
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        buffer = ctypes.create_string_buffer(data, len(data))
        blob_in = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        blob_out = DATA_BLOB()
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(blob_in), "thertix", None, None, None, 0, ctypes.byref(blob_out)
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None


def _dpapi_unprotect(data: bytes) -> Optional[bytes]:  # pragma: no cover - Windows only
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        buffer = ctypes.create_string_buffer(data, len(data))
        blob_in = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        blob_out = DATA_BLOB()
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None


def session_path() -> str:
    return os.path.join(config_mod.app_data_dir(), "session.json")


# ------------------------------------------------------------------- session
class AuthError(Exception):
    pass


class Session:
    """Holds the tokens for the signed in user and keeps them fresh."""

    def __init__(self, cfg: Optional[Dict[str, Any]] = None):
        self.cfg = cfg or config_mod.load()
        self.access_token = ""
        self.refresh_token = ""
        self.expires_at = 0.0
        self.email = ""
        self.last_error = ""
        self._load()

    # ------------------------------------------------------------------ config
    def _platform(self) -> Dict[str, Any]:
        return self.cfg.get("platform") or {}

    def base_url(self) -> str:
        return str(self._platform().get("base_url") or "").rstrip("/")

    def publishable_key(self) -> str:
        return str(self._platform().get("publishable_key") or "").strip()

    def configured(self) -> bool:
        return bool(self.base_url() and self.publishable_key())

    def open_access(self) -> bool:
        """True when the agent syncs with the publishable key and no account.

        This is the default. It is what makes the app open straight in: there
        is no sign-in step, no password and nothing stored on the PC.
        """
        return bool(self._platform().get("open_access", True))

    # -------------------------------------------------------------- persistence
    def _load(self) -> None:
        path = session_path()
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        blob = data.get("refresh_token") or ""
        if not blob:
            return
        raw = base64.b64decode(blob.encode("ascii"))
        plain = _dpapi_unprotect(raw)
        if plain is None:
            plain = raw  # written on a non Windows machine (tests, dev)
        self.refresh_token = plain.decode("utf-8", "replace")
        self.email = str(data.get("email") or "")
        self.expires_at = float(data.get("expires_at") or 0)
        self.access_token = ""  # always fetch a fresh access token after restart

    def _save(self) -> None:
        path = session_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        token_bytes = self.refresh_token.encode("utf-8")
        protected = _dpapi_protect(token_bytes)
        payload = {
            "refresh_token": base64.b64encode(protected or token_bytes).decode("ascii"),
            "protected": protected is not None,
            "email": self.email,
            "expires_at": self.expires_at,
            "saved_at": time.time(),
        }
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def clear(self) -> None:
        self.access_token = ""
        self.refresh_token = ""
        self.expires_at = 0.0
        self.email = ""
        try:
            os.remove(session_path())
        except OSError:
            pass

    # ------------------------------------------------------------------- http
    def _post_auth(self, query: str, body: Dict[str, Any]) -> Dict[str, Any]:
        if not self.configured():
            raise AuthError("platform url or publishable key is not set")
        url = "%s/auth/v1/token?%s" % (self.base_url(), query)
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "apikey": self.publishable_key(),
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")
            except Exception:
                detail = ""
            message = detail
            try:
                parsed = json.loads(detail)
                message = parsed.get("error_description") or parsed.get("msg") or parsed.get("error") or detail
            except ValueError:
                pass
            raise AuthError(_friendly(exc.code, str(message)))
        except (urllib.error.URLError, OSError) as exc:
            raise AuthError("cannot reach %s: %s" % (self.base_url(), getattr(exc, "reason", exc)))
        if not payload.get("access_token"):
            raise AuthError("the platform did not return a session")
        return payload

    def _apply(self, payload: Dict[str, Any], email: str) -> None:
        self.access_token = str(payload.get("access_token") or "")
        self.refresh_token = str(payload.get("refresh_token") or self.refresh_token)
        expires_in = int(payload.get("expires_in") or 3600)
        self.expires_at = time.time() + max(60, expires_in)
        self.email = email or ((payload.get("user") or {}).get("email") or self.email)
        self.last_error = ""
        self._save()

    # ---------------------------------------------------------------- actions
    def sign_in(self, email: str, password: str) -> Dict[str, Any]:
        email = (email or "").strip()
        if not email or not password:
            raise AuthError("email and password are required")
        payload = self._post_auth("grant_type=password", {"email": email, "password": password})
        self._apply(payload, email)
        return {"email": self.email, "expires_at": self.expires_at}

    def refresh(self) -> bool:
        if not self.refresh_token:
            return False
        try:
            payload = self._post_auth(
                "grant_type=refresh_token", {"refresh_token": self.refresh_token}
            )
        except AuthError as exc:
            self.last_error = str(exc)
            if "invalid" in str(exc).lower() or "expired" in str(exc).lower():
                self.clear()
            return False
        self._apply(payload, self.email)
        return True

    def ensure_token(self) -> str:
        """A usable access token, refreshed when it is about to expire."""
        if self.open_access():
            # The publishable key is the public client key: PostgREST treats it
            # as the anonymous role, and row level security decides the rest.
            if not self.publishable_key():
                raise AuthError("publishable key is not set")
            return self.publishable_key()
        if self.access_token and time.time() < self.expires_at - 90:
            return self.access_token
        if self.refresh_token and self.refresh():
            return self.access_token
        if self.access_token and time.time() < self.expires_at:
            return self.access_token
        raise AuthError("not signed in")

    def status(self) -> Dict[str, Any]:
        if self.open_access():
            return {
                "signed_in": True,
                "open_access": True,
                "email": "open access (no account)",
                "expires_at": 0,
                "expires_in": 0,
                "configured": self.configured(),
                "base_url": self.base_url(),
                "last_error": "",
            }
        signed_in = bool(self.refresh_token or (self.access_token and time.time() < self.expires_at))
        return {
            "signed_in": signed_in,
            "email": self.email,
            "expires_at": self.expires_at,
            "expires_in": max(0, int(self.expires_at - time.time())) if signed_in else 0,
            "configured": self.configured(),
            "base_url": self.base_url(),
            "last_error": self.last_error,
        }


def _friendly(code: int, message: str) -> str:
    text = (message or "").strip()
    lowered = text.lower()
    if "invalid login credentials" in lowered or "invalid_grant" in lowered:
        return "email or password is not correct"
    if "email not confirmed" in lowered:
        return "this account still needs email confirmation on the platform"
    if code == 401:
        return "sign in was rejected: %s" % (text or "401")
    if code == 429:
        return "too many sign in attempts, wait a minute and try again"
    return "sign in failed (HTTP %s) %s" % (code, text)
