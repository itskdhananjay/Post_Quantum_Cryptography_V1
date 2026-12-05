"""FastAPI microservice application wrapping BankingPQCServiceController.

Allows non-Python core banking systems (Java, Go, C++, COBOL) to call /v1/seal
and /v1/open over an internal mTLS network without reimplementing PQC.

Run with:
    export PQC_API_KEY="<32-byte-secret>"
    uvicorn pqc_banking.service.app:app --host 127.0.0.1 --port 8443
"""

from __future__ import annotations

import os
from typing import Any

from ..config import SecurityProfile
from ..exceptions import PolicyViolationError
from ..hsm.pkcs11_adapter import HSMClient
from .controller import BankingPQCServiceController, SECURITY_HEADERS, ServiceConfig


def create_fastapi_app(
    config: ServiceConfig | None = None,
    *,
    hsm_client: HSMClient | None = None,
) -> Any:
    """Create and configure the FastAPI application with strict banking security middleware."""
    try:
        from fastapi import FastAPI, Header, Request
        from fastapi.responses import JSONResponse
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise PolicyViolationError(
            "FastAPI microservice requires `fastapi` and `uvicorn` "
            "(`pip install 'pqc-banking-vault[service]'`). "
            "For zero-dependency local testing, use `pqc_banking.service.start_stdlib_http_server`."
        ) from exc

    if config is None:
        api_key = os.environ.get("PQC_API_KEY", "")
        if len(api_key) < 16:
            raise PolicyViolationError("Set PQC_API_KEY environment variable (>= 16 chars)")
        config = ServiceConfig(
            api_key=api_key,
            profile=SecurityProfile(
                os.environ.get("PQC_SECURITY_PROFILE", SecurityProfile.BANKING_HIGH_NIST_L5.value)
            ),
            require_native_backend=os.environ.get("PQC_REQUIRE_NATIVE", "false").lower() == "true",
        )

    controller = BankingPQCServiceController(config, hsm_client=hsm_client)
    app = FastAPI(
        title="PQC Banking Vault Microservice",
        version="1.0.0",
        description="Hybrid Post-Quantum Cryptography (FIPS 203/204/205 + Classical) HSM-backed API",
    )

    class CreateIdentityReq(BaseModel):
        entity_name: str = Field(..., min_length=1, max_length=64)
        tenant_id: str = Field(default="default-bank", min_length=1, max_length=64)
        lifetime_days: int = Field(default=90, ge=1, le=3650)

    class RevokeIdentityReq(BaseModel):
        key_id: str = Field(..., min_length=1)
        tenant_id: str = Field(default="default-bank", min_length=1, max_length=64)

    class SealReq(BaseModel):
        sender_key_id: str
        recipient_key_id: str
        plaintext_b64: str
        tenant_id: str = "default-bank"
        transaction_meta: dict[str, Any] = Field(default_factory=dict)

    class OpenReq(BaseModel):
        envelope_json: str
        recipient_key_id: str
        expected_sender_key_id: str
        tenant_id: str = "default-bank"

    @app.middleware("http")
    async def enforce_size_and_security_headers(request: Request, call_next: Any) -> Any:
        content_len = request.headers.get("content-length")
        if content_len and int(content_len) > config.max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds size limit"}},
                headers=SECURITY_HEADERS,
            )
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response

    def _to_json_response(resp: Any) -> JSONResponse:
        return JSONResponse(status_code=resp.status_code, content=resp.body, headers=resp.headers)

    @app.get("/health")
    def health() -> JSONResponse:
        return _to_json_response(controller.handle_health())

    @app.post("/v1/identities")
    def create_identity(
        body: CreateIdentityReq,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = request.client.host if request.client else "unknown"
        denied = controller.authenticate_and_limit(authorization_header=authorization, client_id=client_id)
        if denied:
            return _to_json_response(denied)
        return _to_json_response(controller.handle_create_identity(body.model_dump()))

    @app.post("/v1/identities/revoke")
    def revoke_identity(
        body: RevokeIdentityReq,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = request.client.host if request.client else "unknown"
        denied = controller.authenticate_and_limit(authorization_header=authorization, client_id=client_id)
        if denied:
            return _to_json_response(denied)
        return _to_json_response(controller.handle_revoke_identity(body.model_dump()))

    @app.post("/v1/seal")
    def seal(
        body: SealReq,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = request.client.host if request.client else "unknown"
        denied = controller.authenticate_and_limit(authorization_header=authorization, client_id=client_id)
        if denied:
            return _to_json_response(denied)
        return _to_json_response(controller.handle_seal(body.model_dump()))

    @app.post("/v1/open")
    def open_tx(
        body: OpenReq,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = request.client.host if request.client else "unknown"
        denied = controller.authenticate_and_limit(authorization_header=authorization, client_id=client_id)
        if denied:
            return _to_json_response(denied)
        return _to_json_response(controller.handle_open(body.model_dump()))

    @app.get("/v1/audit")
    def audit_log(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = request.client.host if request.client else "unknown"
        denied = controller.authenticate_and_limit(authorization_header=authorization, client_id=client_id)
        if denied:
            return _to_json_response(denied)
        return _to_json_response(controller.handle_audit())

    return app
