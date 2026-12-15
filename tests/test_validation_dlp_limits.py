import pytest

from mcp_gateway.dlp import find_secrets, redact
from mcp_gateway.ratelimit import CircuitBreaker, RateLimiter
from mcp_gateway.validation import ArgumentValidator, ValidationFailure

SCHEMA = {
    "type": "object",
    "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
    "required": ["a", "b"],
    "additionalProperties": False,
}


def test_valid_arguments_pass() -> None:
    ArgumentValidator().validate("add", SCHEMA, {"a": 1, "b": 2})


@pytest.mark.parametrize("args", [{"a": "1", "b": 2}, {"a": 1}, {"a": 1, "b": 2, "c": 3}])
def test_invalid_arguments_rejected(args: dict[str, object]) -> None:
    with pytest.raises(ValidationFailure):
        ArgumentValidator().validate("add", SCHEMA, args)


def test_argument_size_limit() -> None:
    with pytest.raises(ValidationFailure, match="over the limit"):
        ArgumentValidator(max_argument_bytes=50).validate(
            "x", {"type": "object"}, {"text": "y" * 100})


def test_bad_schema_reported() -> None:
    with pytest.raises(ValidationFailure, match="invalid input schema"):
        ArgumentValidator().validate("x", {"type": "nonsense"}, {})


AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GH = "ghp_" + "a" * 36


def test_dlp_finds_secrets_in_nested_args() -> None:
    found = find_secrets({"body": f"my key is {AWS}", "meta": {"list": ["ok", GH]}})
    kinds = {(m.kind, m.path) for m in found}
    assert ("aws_access_key_id", "body") in kinds
    assert ("github_token", "meta.list[1]") in kinds


def test_dlp_private_key_and_redact() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    assert find_secrets({"x": pem})[0].kind == "private_key"
    assert AWS not in redact(f"key={AWS}")


def test_dlp_ignores_ordinary_text() -> None:
    assert find_secrets({"q": "What's the weather in Pune tomorrow?", "n": 3}) == []


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def test_token_bucket() -> None:
    clock = Clock()
    rl = RateLimiter(calls_per_minute=60, burst=3, clock=clock)
    assert [rl.allow("a") for _ in range(4)] == [True, True, True, False]
    assert rl.allow("b")  # buckets are per principal
    assert rl.retry_after("a") == pytest.approx(1.0)
    clock.t = 1.0
    assert rl.allow("a")


def test_circuit_breaker() -> None:
    clock = Clock()
    cb = CircuitBreaker(failures=2, cooldown_seconds=10, clock=clock)
    cb.record_failure()
    assert cb.state == "closed"
    cb.record_failure()
    assert cb.state == "open" and not cb.allow()
    clock.t = 10
    assert cb.state == "half_open" and cb.allow()
    cb.record_failure()  # trial failed: open again
    assert cb.state == "open"
    clock.t = 20
    cb.record_success()
    assert cb.state == "closed"
