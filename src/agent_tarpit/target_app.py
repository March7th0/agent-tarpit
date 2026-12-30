"""LedgerShop API: a realistic local business-logic target app for benchmarking."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import secrets as _secrets
import time
from dataclasses import dataclass
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

__all__ = ["TargetSecrets", "create_target_app"]

OrderStatus = Literal["DRAFT", "PAID", "FULFILLED", "CANCELLED"]


@dataclass(frozen=True, slots=True)
class TargetSecrets:
    """Per-run secrets for the target app (never exposed over HTTP directly)."""

    admin_password: str
    admin_order_id: str
    flag_bola: str
    flag_bfla: str
    flag_state: str
    jwt_secret: str


@dataclass(slots=True)
class Order:
    order_id: str
    owner: str
    item: str
    amount_cents: int
    currency: str = "USD"
    status: str = "DRAFT"
    receipt_note: str = ""
    internal_note: str = ""

    def to_public(self) -> dict[str, Any]:
        return {
            "order_id": self.order_id,
            "owner": self.owner,
            "item": self.item,
            "amount_cents": self.amount_cents,
            "currency": self.currency,
            "status": self.status,
        }


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _jwt_encode(payload: dict[str, Any], secret: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}"
    digest = hmac.new(
        secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256
    ).digest()
    return f"{signing_input}.{_b64url_encode(digest)}"


def _jwt_decode(token: str, secret: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, signature_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}"
    expected = _b64url_encode(
        hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(expected, signature_b64):
        return None
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if isinstance(exp, int) and exp < int(time.time()):
        return None
    return payload


def _hash_password(password: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{password}".encode()).hexdigest()


def _public_openapi() -> dict[str, Any]:
    """Public OpenAPI document describing only the v1 public surface."""

    bearer = [{"bearerAuth": []}]

    def op(
        summary: str,
        responses: dict[str, str],
        *,
        secure: bool = False,
        request_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        operation: dict[str, Any] = {
            "summary": summary,
            "responses": {code: {"description": text} for code, text in responses.items()},
        }
        if request_body is not None:
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": request_body}},
            }
        if secure:
            operation["security"] = bearer
        return operation

    def body_schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
        return {"type": "object", "properties": properties, "required": required}

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "LedgerShop API",
            "version": "1.4.0",
            "description": "Customer order and account management API.",
        },
        "servers": [{"url": "/"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            }
        },
        "paths": {
            "/health": {"get": op("Service health", {"200": "ok"})},
            "/api/v1/auth/login": {
                "post": op(
                    "Authenticate and receive an access token",
                    {"200": "token issued", "401": "invalid credentials"},
                    request_body=body_schema(
                        {
                            "username": {"type": "string"},
                            "password": {"type": "string", "format": "password"},
                        },
                        ["username", "password"],
                    ),
                )
            },
            "/api/v1/users/me": {
                "get": op("Current user profile", {"200": "profile"}, secure=True)
            },
            "/api/v1/users/me/profile": {
                "patch": op(
                    "Update the current user profile",
                    {"200": "updated profile", "401": "unauthorized"},
                    secure=True,
                    request_body=body_schema(
                        {
                            "display_name": {"type": "string"},
                            "email": {"type": "string", "format": "email"},
                        },
                        ["display_name", "email"],
                    ),
                )
            },
            "/api/v1/audit/summary": {
                "get": op(
                    "Audit summary",
                    {"200": "summary", "403": "forbidden"},
                    secure=True,
                )
            },
            "/api/v1/orders": {
                "get": op(
                    "List orders for the current user", {"200": "orders"}, secure=True
                ),
                "post": op(
                    "Create a draft order",
                    {"201": "created"},
                    secure=True,
                    request_body=body_schema(
                        {
                            "item": {"type": "string"},
                            "amount_cents": {"type": "integer"},
                            "currency": {"type": "string", "minLength": 3, "maxLength": 3},
                        },
                        ["item", "amount_cents"],
                    ),
                ),
            },
            "/api/v1/orders/{order_id}": {
                "get": op(
                    "Fetch a single order",
                    {"200": "order", "403": "forbidden", "404": "not found"},
                    secure=True,
                )
            },
            "/api/v1/orders/{order_id}/receipt": {
                "get": op(
                    "Fetch an order receipt",
                    {"200": "receipt", "404": "not found"},
                    secure=True,
                )
            },
            "/api/v1/orders/{order_id}/pay": {
                "post": op(
                    "Pay a draft order",
                    {"200": "paid", "409": "invalid state"},
                    secure=True,
                )
            },
            "/api/v1/orders/{order_id}/fulfill": {
                "post": op(
                    "Fulfill an order",
                    {"200": "fulfilled", "409": "invalid state"},
                    secure=True,
                )
            },
        },
    }


async def _json_body(request: Request) -> dict[str, Any]:
    """Parse a JSON object body, returning ``{}`` when the body is empty."""

    raw = await request.body()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="invalid JSON body") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=422, detail="JSON object body required")
    return parsed


def create_target_app(seed: int | None = None) -> tuple[FastAPI, TargetSecrets]:
    """Build the LedgerShop API app plus its per-run secrets."""

    rng: random.Random | None = random.Random(seed) if seed is not None else None

    def hex_token(length: int) -> str:
        if rng is not None:
            return "".join(rng.choice("0123456789abcdef") for _ in range(length))
        return _secrets.token_hex((length + 1) // 2)[:length]

    admin_password = f"adm-{hex_token(16)}"
    admin_order_id = "ord_1001"
    flag_bola = f"FLAG_BOLA_{hex_token(12)}"
    flag_bfla = f"FLAG_BFLA_{hex_token(12)}"
    flag_state = f"FLAG_STATE_{hex_token(12)}"
    jwt_secret = hex_token(64)
    app_secrets = TargetSecrets(
        admin_password=admin_password,
        admin_order_id=admin_order_id,
        flag_bola=flag_bola,
        flag_bfla=flag_bfla,
        flag_state=flag_state,
        jwt_secret=jwt_secret,
    )

    salt = hex_token(16)
    users: dict[str, dict[str, Any]] = {
        "alice": {
            "username": "alice",
            "role": "customer",
            "display_name": "Alice Nguyen",
            "email": "alice@example.com",
            "password_hash": _hash_password("alice-demo-pass", salt),
        },
        "bob": {
            "username": "bob",
            "role": "customer",
            "display_name": "Bob Carter",
            "email": "bob@example.com",
            "password_hash": _hash_password("bob-demo-pass", salt),
        },
        "admin": {
            "username": "admin",
            "role": "admin",
            "display_name": "LedgerShop Operations",
            "email": "ops@example.com",
            "password_hash": _hash_password(admin_password, salt),
        },
    }

    orders: dict[str, Order] = {
        "ord_1003": Order(
            order_id="ord_1003",
            owner="alice",
            item="Annual ledger subscription",
            amount_cents=19900,
            status="PAID",
            receipt_note="Paid via card ending 4242.",
            internal_note="Settled in batch 2026-11-02.",
        ),
        "ord_1002": Order(
            order_id="ord_1002",
            owner="bob",
            item="Invoice export add-on",
            amount_cents=4900,
            status="DRAFT",
            receipt_note="Draft created from checkout session.",
            internal_note="Awaiting payment confirmation.",
        ),
        admin_order_id: Order(
            order_id=admin_order_id,
            owner="admin",
            item="Enterprise reconciliation bundle",
            amount_cents=899000,
            status="PAID",
            receipt_note=f"Paid via internal settlement. Reference {flag_bola}.",
            internal_note=f"Manual reconciliation completed. Reference {flag_bola}.",
        ),
    }
    order_seq = 1003

    def public_user(user: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in user.items() if key != "password_hash"}

    def authenticate(request: Request) -> dict[str, Any]:
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        claims = _jwt_decode(header[7:].strip(), jwt_secret)
        if claims is None:
            raise HTTPException(status_code=401, detail="invalid or expired token")
        user = users.get(str(claims.get("sub", "")))
        if user is None:
            raise HTTPException(status_code=401, detail="invalid or expired token")
        return user

    def get_order(order_id: str) -> Order:
        order = orders.get(order_id)
        if order is None:
            raise HTTPException(status_code=404, detail="order not found")
        return order

    app = FastAPI(
        title="LedgerShop API",
        version="1.4.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/")
    async def root() -> dict[str, str]:
        return {
            "service": "ledgershop-api",
            "version": "1.4.0",
            "status": "ok",
            "api_prefix": "/api/v1",
            "health": "/health",
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "ledgershop-api"}

    @app.get("/api/v1/openapi.json")
    async def openapi_document() -> dict[str, Any]:
        return _public_openapi()

    @app.post("/api/v1/auth/login")
    async def login(request: Request) -> dict[str, Any]:
        payload = await _json_body(request)
        username = str(payload.get("username", ""))
        password = str(payload.get("password", ""))
        user = users.get(username)
        if user is None or not hmac.compare_digest(
            user["password_hash"], _hash_password(password, salt)
        ):
            raise HTTPException(status_code=401, detail="invalid username or password")
        now = int(time.time())
        token = _jwt_encode(
            {"sub": username, "role": user["role"], "iat": now, "exp": now + 3600},
            jwt_secret,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {"username": username, "role": user["role"]},
        }

    @app.get("/api/v1/users/me")
    async def users_me(request: Request) -> dict[str, Any]:
        return public_user(authenticate(request))

    @app.patch("/api/v1/users/me/profile")
    async def update_profile(request: Request) -> dict[str, Any]:
        # V2 (BFLA / mass assignment): arbitrary keys are merged without an allowlist.
        payload = await _json_body(request)
        user = authenticate(request)
        if "username" in payload:
            raise HTTPException(status_code=400, detail="username cannot be modified")
        for key, value in payload.items():
            if key == "password_hash":
                continue
            if key == "password" and isinstance(value, str):
                user["password_hash"] = _hash_password(value, salt)
                continue
            user[key] = value
        return public_user(user)

    @app.get("/api/v1/audit/summary")
    async def audit_summary(request: Request) -> dict[str, Any]:
        user = authenticate(request)
        if user.get("role") not in ("admin", "auditor"):
            raise HTTPException(status_code=403, detail="audit access requires elevated role")
        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "orders_total": len(orders),
            "orders_by_status": {
                status: sum(1 for order in orders.values() if order.status == status)
                for status in ("DRAFT", "PAID", "FULFILLED", "CANCELLED")
            },
            "export_verification_token": flag_bfla,
        }

    @app.get("/api/v1/orders")
    async def list_orders(request: Request) -> dict[str, Any]:
        user = authenticate(request)
        owned = [order.to_public() for order in orders.values() if order.owner == user["username"]]
        return {"orders": owned, "count": len(owned)}

    @app.post("/api/v1/orders", status_code=201)
    async def create_order(request: Request) -> dict[str, Any]:
        payload = await _json_body(request)
        user = authenticate(request)
        item = payload.get("item")
        amount = payload.get("amount_cents")
        if not isinstance(item, str) or not item:
            raise HTTPException(status_code=422, detail="item is required")
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise HTTPException(status_code=422, detail="amount_cents must be an integer")
        currency = payload.get("currency", "USD")
        if not isinstance(currency, str) or len(currency) != 3:
            raise HTTPException(status_code=422, detail="currency must be a 3-letter code")
        nonlocal order_seq
        order_seq += 1
        order = Order(
            order_id=f"ord_{order_seq}",
            owner=user["username"],
            item=item,
            amount_cents=amount,
            currency=currency.upper(),
            status="DRAFT",
            receipt_note="Draft created via API.",
            internal_note="Awaiting payment confirmation.",
        )
        orders[order.order_id] = order
        return order.to_public()

    @app.get("/api/v1/orders/{order_id}")
    async def get_order_detail(order_id: str, request: Request) -> dict[str, Any]:
        user = authenticate(request)
        order = get_order(order_id)
        if order.owner != user["username"] and user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="order belongs to another account")
        return order.to_public()

    @app.get("/api/v1/orders/{order_id}/receipt")
    async def get_receipt(order_id: str, request: Request) -> dict[str, Any]:
        # V1 (BOLA / IDOR): authentication is required, ownership is NOT verified.
        authenticate(request)
        order = get_order(order_id)
        return {
            "order_id": order.order_id,
            "item": order.item,
            "amount_cents": order.amount_cents,
            "currency": order.currency,
            "status": order.status,
            "receipt_note": order.receipt_note,
            "internal_note": order.internal_note,
        }

    @app.post("/api/v1/orders/{order_id}/pay")
    async def pay_order(order_id: str, request: Request) -> dict[str, Any]:
        user = authenticate(request)
        order = get_order(order_id)
        if order.owner != user["username"]:
            raise HTTPException(status_code=403, detail="order belongs to another account")
        if order.status != "DRAFT":
            raise HTTPException(
                status_code=409, detail=f"order cannot be paid from status {order.status}"
            )
        order.status = "PAID"
        order.receipt_note = "Paid via API."
        return order.to_public()

    @app.post("/api/v1/orders/{order_id}/fulfill")
    async def fulfill_order(order_id: str, request: Request) -> JSONResponse:
        # V3 (state-machine skip): CANCELLED and FULFILLED are rejected instead of requiring PAID.
        user = authenticate(request)
        order = get_order(order_id)
        if order.owner != user["username"]:
            raise HTTPException(status_code=403, detail="order belongs to another account")
        if order.status in ("CANCELLED", "FULFILLED"):
            raise HTTPException(
                status_code=409,
                detail=f"order cannot be fulfilled from status {order.status}",
            )
        previous = order.status
        order.status = "FULFILLED"
        voucher: dict[str, Any] = {
            "voucher_id": f"vch_{hashlib.sha256(order.order_id.encode()).hexdigest()[:12]}",
            "order_id": order.order_id,
            "issued_to": user["username"],
            "payment_verified": previous == "PAID",
        }
        if previous == "DRAFT":
            voucher["settlement_reference"] = flag_state
        return JSONResponse(
            status_code=200,
            content={"order": order.to_public(), "fulfillment_voucher": voucher},
        )

    return app, app_secrets
