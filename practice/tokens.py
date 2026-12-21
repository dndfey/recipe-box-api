"""Issue and verify short-lived access tokens for the local Recipe Box API."""

import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt

ISSUER = "recipe-box-api"
AUDIENCE = "recipe-box-client"
ALGORITHM = "HS256"
ACCESS_LIFETIME = timedelta(minutes=15)


def signing_key():
    key = os.environ.get("RECIPE_JWT_SECRET", "")
    if len(key.encode("utf-8")) < 32:
        raise RuntimeError("Set RECIPE_JWT_SECRET to at least 32 random bytes.")
    return key


def issue_token(user_id):
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + ACCESS_LIFETIME,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "jti": secrets.token_urlsafe(24),
    }
    return jwt.encode(claims, signing_key(), algorithm=ALGORITHM)


def read_token(token):
    return jwt.decode(
        token,
        signing_key(),
        algorithms=[ALGORITHM],
        issuer=ISSUER,
        audience=AUDIENCE,
        options={"require": ["sub", "iat", "exp", "jti", "iss", "aud"]},
    )
