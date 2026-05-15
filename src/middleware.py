"""Auth middleware for FastAPI.
Author: Jimil Joshi
"""
import os
from functools import wraps
from typing import Callable


BYPASS_PATHS = {"/health", "/metrics", "/readiness"}


def require_auth(session_store):
    def decorator(func: Callable):
        @wraps(func)
        async def wrapper(request, *args, **kwargs):
            if request.url.path in BYPASS_PATHS:
                return await func(request, *args, **kwargs)

            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return {"error": "missing_token"}, 401

            token = auth_header[7:]
            session = session_store.get(token)
            if not session:
                return {"error": "invalid_session"}, 401

            request.state.user_id = int(session["user_id"])
            request.state.session_token = token
            return await func(request, *args, **kwargs)
        return wrapper
    return decorator
