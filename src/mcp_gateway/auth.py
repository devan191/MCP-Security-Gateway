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
import threading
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


MAX_TOKEN_BYTES = 16_000


class JwksKeys:
    """Signing keys from the identity provider's JWKS endpoint.

    A token with an unknown key id normally makes the client fetch the key set
    again. Without a limit, anyone could make the gateway hammer the identity
    provider by sending tokens with random key ids, so a refresh happens at most
    once per ``min_refresh_seconds``.
    """

    def __init__(self, url: str, *, min_refresh_seconds: float = 60.0, timeout: float = 5.0,
                 clock: Any = time.monotonic) -> None:
        self._client = jwt.PyJWKClient(url, cache_keys=False, cache_jwk_set=True,
                                       lifespan=300, timeout=int(timeout))
        self._min_refresh = min_refresh_seconds
        self._clock = clock
        self._last_refresh = float("-inf")
        self._lock = threading.Lock()

    def key_for(self, token: str) -> Any:
        kid = jwt.get_unverified_header(token).get("kid")
        with self._lock:
            key = self._find(self._client.get_signing_keys(), kid)
            if key is None and self._clock() - self._last_refresh >= self._min_refresh:
                self._last_refresh = self._clock()
                key = self._find(self._client.get_signing_keys(refresh=True), kid)
        if key is None:
            raise jwt.PyJWKClientError("no signing key matches the token's key id")
        return key

    @staticmethod
    def _find(keys: list[jwt.PyJWK], kid: Any) -> Any:
        if kid is None:
            return keys[0].key if len(keys) == 1 else None
        for k in keys:
            if k.key_id == kid:
                return k.key
        return None


class JwtTokenVerifier:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self.audience = config.audience or config.resource_url
        self._jwks = JwksKeys(config.jwks_url) if config.jwks_url else None

    def _decode(self, token: str) -> dict[str, Any]:
        if self._jwks is not None:
            key: Any = self._jwks.key_for(token)
        else:
            assert self.config.jwt_secret is not None
            key = self.config.jwt_secret
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=self.config.jwt_algorithms,
            audience=self.audience,
            issuer=self.config.issuer_url,
            options={"require": ["exp", "sub", "iss", "aud"]},
            leeway=30,
        )
        if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
            raise jwt.InvalidTokenError("sub must be a non-empty string")
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        if len(token) > MAX_TOKEN_BYTES:
            log.info("rejected bearer token", extra={"error": "token too large"})
            return None
        try:
            # JWKS lookups do blocking HTTP, so keep them off the event loop.
            claims = await anyio.to_thread.run_sync(self._decode, token)
        except (jwt.PyJWTError, ValueError) as exc:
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
        if len(token) > MAX_TOKEN_BYTES:
            return None
        match: str | None = None
        # Compare against every token so the time taken doesn't reveal which one matched.
        for known, principal in self.tokens.items():
            if hmac.compare_digest(known.encode(), token.encode()):
                match = principal
        if match is None:
            return None
        return AccessToken(
            token=token, client_id=match, scopes=self.scopes,
            expires_at=int(time.time()) + 3600, resource=self.resource, subject=match,
        )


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
