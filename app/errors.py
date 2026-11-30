from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


def unauthorized(msg="Authentication required.", code="UNAUTHENTICATED"):
    return ApiError(401, code, msg)


def forbidden(msg="You do not have permission to do that.", code="FORBIDDEN"):
    return ApiError(403, code, msg)


def not_found(what="Resource"):
    return ApiError(404, "NOT_FOUND", f"{what} not found.")


def bad_request(msg, code="BAD_REQUEST"):
    return ApiError(400, code, msg)


def conflict(msg, code="CONFLICT"):
    return ApiError(409, code, msg)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(_: Request, e: ApiError):
        return JSONResponse({"error": {"code": e.code, "message": e.message}}, status_code=e.status,
                            headers={"WWW-Authenticate": "Bearer"} if e.status == 401 else None)

    @app.exception_handler(RequestValidationError)
    async def _val(_: Request, e: RequestValidationError):
        # Never echo submitted values back (they may be passwords); report only where and why.
        fields = [{"field": ".".join(str(p) for p in err["loc"] if p != "body"), "message": err["msg"]} for err in e.errors()]
        return JSONResponse({"error": {"code": "VALIDATION_ERROR", "message": "Invalid request.", "fields": fields}}, status_code=422)
