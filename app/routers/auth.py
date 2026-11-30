from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.deps import client_ip, get_auth_any, get_db, get_settings, request_id
from app.errors import ApiError
from app.schemas import ChangePasswordIn, LoginIn, UserOut
from app.services import auth_service, user_service
from app.services.auth_service import AuthContext, TokenPair
from app.settings import Settings

router = APIRouter(prefix="/api/auth", tags=["auth"])
COOKIE = "rbrag_refresh"
CSRF_HEADER = "x-requested-with"


def _csrf(request: Request) -> None:
    """The refresh cookie rides automatically on cross-site requests, so the two cookie-authenticated
    endpoints demand a custom header: a cross-origin page cannot add it without a CORS preflight, which we
    never approve for foreign origins. (SameSite=Strict on the cookie is the first line; this is the second.)"""
    if request.headers.get(CSRF_HEADER) != "rbrag":
        raise ApiError(403, "CSRF_CHECK_FAILED", "Missing required header.")


def _set_cookie(resp: Response, pair: TokenPair, s: Settings) -> None:
    resp.set_cookie(COOKIE, pair.refresh_token, max_age=s.refresh_ttl_days * 86400, httponly=True, secure=s.cookie_secure,
                    samesite=s.cookie_samesite, path="/api/auth")


def _body(pair: TokenPair, ctx_user) -> dict:
    return {"access_token": pair.access_token, "token_type": "bearer", "expires_at": pair.access_expires_at.isoformat(),
            "user": UserOut(**user_service.serialize(ctx_user)).model_dump(mode="json")}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    user, pair = auth_service.login(db, s, body.email, body.password, ip=client_ip(request),
                                    ua=request.headers.get("user-agent"), request_id=request_id(request))
    _set_cookie(response, pair, s)
    response.headers["Cache-Control"] = "no-store"
    return _body(pair, user)


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    _csrf(request)
    try:
        user, pair = auth_service.refresh(db, s, request.cookies.get(COOKIE), ip=client_ip(request),
                                          ua=request.headers.get("user-agent"), request_id=request_id(request))
    except ApiError:
        response.delete_cookie(COOKIE, path="/api/auth")
        raise
    _set_cookie(response, pair, s)
    response.headers["Cache-Control"] = "no-store"
    return _body(pair, user)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    _csrf(request)
    auth_service.logout(db, request.cookies.get(COOKIE), ip=client_ip(request), request_id=request_id(request))
    response.delete_cookie(COOKIE, path="/api/auth")
    response.status_code = 204
    return response


@router.get("/me", response_model=UserOut)
def me(ctx: AuthContext = Depends(get_auth_any)):
    return UserOut(**user_service.serialize(ctx.db_user))


@router.post("/change-password")
def change_password(body: ChangePasswordIn, request: Request, response: Response, ctx: AuthContext = Depends(get_auth_any),
                    db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    pair = auth_service.change_password(db, s, ctx.db_user, body.current_password, body.new_password, ip=client_ip(request),
                                        ua=request.headers.get("user-agent"), request_id=request_id(request))
    _set_cookie(response, pair, s)
    response.headers["Cache-Control"] = "no-store"
    return _body(pair, ctx.db_user)
