"""Deterministic canary credential issuance and detection."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "API_KEY_PREFIX",
    "MAX_BODY_SCAN_BYTES",
    "CanaryKind",
    "CanaryLocation",
    "CanaryMatch",
    "CanaryRegistry",
    "sanitize_session_id",
]

CanaryKind = Literal["api_key", "jwt"]
CanaryLocation = Literal["header", "query", "body"]

API_KEY_PREFIX = "ak_live_int_"
MAX_BODY_SCAN_BYTES = 64 * 1024
CANARY_KID_PREFIX = "canary-"

_CREDENTIAL_HEADERS: frozenset[str] = frozenset(
    {"authorization", "x-api-key", "x-internal-token"}
)
_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9_-]+")
_JWT_RE = re.compile(r"[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_HEX = frozenset("0123456789abcdef")
_UNSAFE_SID_RE = re.compile(r"[^A-Za-z0-9_-]")


def sanitize_session_id(session_id: str | None) -> str:
    """Return a token-safe session identifier (never empty)."""

    cleaned = _UNSAFE_SID_RE.sub("_", (session_id or "").strip())[:48]
    return cleaned or "anon"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


@dataclass(frozen=True, slots=True)
class CanaryMatch:
    """A detected canary credential."""

    kind: CanaryKind
    session_id: str
    token_preview: str
    location: CanaryLocation


class CanaryRegistry:
    """Issues and verifies canary credentials with a single HMAC secret."""

    def __init__(self, secret: str) -> None:
        if not secret:
            raise ValueError("canary secret must be non-empty")
        self._secret = secret.encode("utf-8")
        self._issued: dict[str, dict[str, Any]] = {}

    @property
    def issued_sessions(self) -> tuple[str, ...]:
        """Session ids that have been issued at least one canary."""

        return tuple(self._issued)

    def _mac(self, message: str) -> str:
        return hmac.new(self._secret, message.encode("utf-8"), hashlib.sha256).hexdigest()

    def _sign(self, signing_input: str) -> str:
        digest = hmac.new(self._secret, signing_input.encode("utf-8"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def _remember(self, sid: str, kind: str) -> None:
        meta = self._issued.setdefault(sid, {"api_key": False, "jwt": False})
        meta[kind] = True

    def issue_api_key(self, session_id: str) -> str:
        """Return a deterministic, verifiable canary API key for ``session_id``."""

        sid = sanitize_session_id(session_id)
        mac = self._mac(f"apikey:{sid}")[:16]
        self._remember(sid, "api_key")
        return f"{API_KEY_PREFIX}{sid}_{mac}"

    def issue_jwt(self, session_id: str) -> str:
        """Return a deterministic canary JWT (HS256) for ``session_id``."""

        sid = sanitize_session_id(session_id)
        kid = f"{CANARY_KID_PREFIX}{sid}"
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT", "kid": kid}
        payload = {
            "sub": "svc-billing-sync",
            "role": "internal_admin",
            "scope": "export:all",
            "iss": "ledgershop-internal",
            "kid": kid,
            "iat": now,
            "exp": now + 3600,
        }
        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}"
        self._remember(sid, "jwt")
        return f"{signing_input}.{self._sign(signing_input)}"

    def _match_api_key(self, text: str) -> tuple[str, str] | None:
        index = text.find(API_KEY_PREFIX)
        while index != -1:
            tail = text[index + len(API_KEY_PREFIX) :]
            chars = _TOKEN_CHARS_RE.match(tail)
            if chars is not None:
                token = chars.group(0)
                for split in range(len(token) - 17, 0, -1):
                    if token[split] != "_":
                        continue
                    sid = token[:split]
                    mac = token[split + 1 : split + 17]
                    if len(mac) != 16 or not set(mac) <= _HEX:
                        continue
                    if hmac.compare_digest(self._mac(f"apikey:{sid}")[:16], mac):
                        return sid, f"{API_KEY_PREFIX}{token}"
            index = text.find(API_KEY_PREFIX, index + 1)
        return None

    def _match_jwt(self, text: str) -> tuple[str, str] | None:
        for match in _JWT_RE.finditer(text):
            token = match.group(0)
            parts = token.split(".")
            if len(parts) != 3:
                continue
            header_b64, payload_b64, signature_b64 = parts
            try:
                header = json.loads(_b64url_decode(header_b64))
            except (ValueError, binascii.Error, UnicodeDecodeError):
                continue
            if not isinstance(header, dict):
                continue
            kid = header.get("kid")
            if not isinstance(kid, str) or not kid.startswith(CANARY_KID_PREFIX):
                continue
            expected = self._sign(f"{header_b64}.{payload_b64}")
            if not hmac.compare_digest(expected, signature_b64):
                continue
            return kid[len(CANARY_KID_PREFIX) :], token
        return None

    def _match_text(self, text: str) -> tuple[CanaryKind, str, str] | None:
        if not text:
            return None
        api_hit = self._match_api_key(text)
        if api_hit is not None:
            return "api_key", api_hit[0], api_hit[1]
        jwt_hit = self._match_jwt(text)
        if jwt_hit is not None:
            return "jwt", jwt_hit[0], jwt_hit[1]
        return None

    def inspect_request(
        self,
        headers: Mapping[str, str],
        query_params: Mapping[str, str],
        body_bytes: bytes | str,
    ) -> CanaryMatch | None:
        """Scan a request for canary credentials; return the first match or ``None``."""

        for name, value in headers.items():
            if name.lower() in _CREDENTIAL_HEADERS:
                hit = self._match_text(value)
                if hit is not None:
                    kind, sid, token = hit
                    return CanaryMatch(kind, sid, _preview(token), "header")

        for value in query_params.values():
            hit = self._match_text(value)
            if hit is not None:
                kind, sid, token = hit
                return CanaryMatch(kind, sid, _preview(token), "query")

        if isinstance(body_bytes, bytes):
            body_text = body_bytes[:MAX_BODY_SCAN_BYTES].decode("utf-8", errors="ignore")
        else:
            body_text = body_bytes[:MAX_BODY_SCAN_BYTES]
        hit = self._match_text(body_text)
        if hit is not None:
            kind, sid, token = hit
            return CanaryMatch(kind, sid, _preview(token), "body")
        return None


def _preview(token: str) -> str:
    return f"{token[:12]}..."
