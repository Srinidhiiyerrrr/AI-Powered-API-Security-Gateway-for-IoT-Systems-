import os
import secrets
import time

import jwt

SECRET_KEY = os.getenv("GATEWAY_JWT_SECRET") or secrets.token_urlsafe(48)
if len(SECRET_KEY.encode()) < 32:
    raise RuntimeError("GATEWAY_JWT_SECRET must contain at least 32 bytes")
ALGORITHM = "HS256"
TOKEN_TTL_SECONDS = 3600


def issue_token(device_id):
    now = int(time.time())
    payload = {"device_id": device_id, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["device_id", "iat", "exp"]},
        )
        return payload["device_id"]
    except (jwt.InvalidTokenError, TypeError, ValueError):
        return None
