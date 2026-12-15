"""Bearer-token verification for HTTP clients.

The gateway is an OAuth 2.1 *resource server*: it checks tokens issued by your
identity provider but never issues them. Two verifiers are provided:

* :class:`JwtTokenVerifier` checks signature, expiry, issuer and audience, using
  either the provider's JWKS endpoint (RS256/ES256) or a shared secret (HS256,
  for development).
* :class:`StaticTokenVerifier` maps fixed tokens to principals, for local demos.
"""

from __future__ import annotations

import hmac
import logging
import time
from typing import Any

import anyio
import jwt
from mcp.server.auth.provider import AccessToken

from mcp_gateway.config import AuthConfig

log = logging.getLogger(__name__)


def _scopes(claims: dict[str, Any]) -> list[str]:
    raw = claims.get("scope", claims.get("scp", []))
    if isinstance(raw, str):
        return raw.split()
    if isinstance(raw, list):
        return [str(s) for s in raw]
    return []


class JwtTokenVerifier:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self.audience = config.audience or config.resource_url
        self._jwks = jwt.PyJWKClient(config.jwks_url, cache_keys=True) if config.jwks_url else None

    def _decode(self, token: str) -> dict[str, Any]:
        if self._jwks is not None:
            key: Any = self._jwks.get_signing_key_from_jwt(token).key
        else:
            assert self.config.jwt_secret is not None
            key = self.config.jwt_secret
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=self.config.jwt_algorithms,
            audience=self.audience,
            issuer=self.config.issuer_url,
            options={"require": ["exp", "sub"]},
            leeway=30,
        )
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # JWKS lookups do blocking HTTP, so keep them off the event loop.
            claims = await anyio.to_thread.run_sync(self._decode, token)
        except jwt.PyJWTError as exc:
            log.info("rejected bearer token", extra={"error": type(exc).__name__})
            return None
        return AccessToken(
            token=token,
            client_id=str(claims.get("azp") or claims.get("client_id") or claims["sub"]),
            scopes=_scopes(claims),
            expires_at=int(claims["exp"]),
            resource=self.audience,
            subject=str(claims["sub"]),
            claims=claims,
        )


class StaticTokenVerifier:
    def __init__(self, config: AuthConfig) -> None:
        self.tokens = dict(config.static_tokens)
        self.resource = config.resource_url
        self.scopes = list(config.required_scopes)

    async def verify_token(self, token: str) -> AccessToken | None:
        for known, principal in self.tokens.items():
            if hmac.compare_digest(known.encode(), token.encode()):
                return AccessToken(
                    token=token, client_id=principal, scopes=self.scopes,
                    expires_at=int(time.time()) + 3600, resource=self.resource,
                    subject=principal,
                )
        return None


def mint_dev_token(
    secret: str, subject: str, *, issuer: str, audience: str,
    scopes: list[str] | None = None, ttl_seconds: int = 3600,
) -> str:
    """Create an HS256 token for local testing. Never use shared secrets in production."""
    now = int(time.time())
    payload = {
        "sub": subject, "iss": issuer, "aud": audience, "iat": now, "exp": now + ttl_seconds,
        "scope": " ".join(scopes or []),
    }
    return jwt.encode(payload, secret, algorithm="HS256")
