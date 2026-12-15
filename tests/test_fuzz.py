"""Property-based fuzzing of everything that parses input an attacker controls.

Each property says "never crashes, never hangs, never lets this through", for inputs
hypothesis invents. Run more examples with HYPOTHESIS_PROFILE=deep.
"""

from __future__ import annotations

import ipaddress
import os
import time
from typing import Any

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mcp_gateway.config import ConfigError, load_config
from mcp_gateway.dlp import find_secrets, redact
from mcp_gateway.netguard import UrlGuard, parse_ip
from mcp_gateway.normalize import argument_variants, fold
from mcp_gateway.policy import PolicyConfig, PolicyEngine
from mcp_gateway.scanner import ToolScanner
from mcp_gateway.validation import ArgumentValidator, ValidationFailure

settings.register_profile("default", max_examples=150, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("deep", max_examples=3000, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

# Text with the characters attackers like: invisibles, bidi, homoglyphs, escapes, NULs.
_TRICKY = st.sampled_from(list("​‍⁠﻿‮⁦\U000e0041ао"
                               "е\x1b\x00\n\t%/\\.@:[]{}<>\"'"))
TEXT = st.text(st.one_of(st.characters(), _TRICKY), max_size=400)
JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | TEXT,
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(TEXT, inner, max_size=5),
    max_leaves=30,
)
ARGS = st.dictionaries(st.text(max_size=20), JSON, max_size=6)


@given(TEXT)
def test_fold_removes_invisibles_and_is_stable(text: str) -> None:
    out = fold(text)
    assert not any(ch in out for ch in "​‍⁠﻿‮⁦\U000e0041\x1b")
    assert fold(out) == out


@given(TEXT)
def test_argument_variants_are_bounded(text: str) -> None:
    variants = argument_variants(text, 4096)
    assert text in variants or len(text) > 4096
    assert len(variants) <= 12


@given(TEXT, st.text(max_size=200), TEXT)
def test_scanner_never_crashes(name: str, description: str, extra: str) -> None:
    s = ToolScanner()
    report = s.scan_tool(name, description, {"type": "object", "properties": {
        "x": {"type": "string", "description": extra}}})
    assert 0.0 <= report.score <= 1.0
    assert s.scan_text(description + extra).verdict in {"clean", "suspicious", "malicious"}


@pytest.mark.parametrize("unit", [
    "a", "@", " to ", "please ", "send ", "{'", "[](", "![x](http://a?b=", "<!--", "​",
    "a" * 47 + "=", "ignore ", "@ai-", "x@y.", ", please unlock my ", "%2e%2e%2f",
])
def test_scanner_is_fast_on_pathological_input(unit: str) -> None:
    # Python's re has no timeout, so every rule must stay roughly linear.
    text = unit * (200_000 // len(unit))
    s = ToolScanner()
    start = time.perf_counter()
    s.scan_text(text)
    s.scan_tool("t", text[:20_000], {"type": "object"})
    assert time.perf_counter() - start < 3.0, unit


@given(ARGS)
def test_dlp_never_crashes(args: dict[str, Any]) -> None:
    find_secrets(args)
    for value in args.values():
        if isinstance(value, str):
            redact(value)


@given(ARGS)
def test_url_guard_never_crashes(args: dict[str, Any]) -> None:
    UrlGuard().check_arguments(args)


INTERNAL = st.one_of(
    st.ip_addresses(network="127.0.0.0/8"),
    st.ip_addresses(network="10.0.0.0/8"),
    st.ip_addresses(network="192.168.0.0/16"),
    st.ip_addresses(network="169.254.0.0/16"),
    st.ip_addresses(network="::1/128"),
    st.ip_addresses(network="fc00::/7"),
)


@given(INTERNAL, st.sampled_from(["dotted", "int", "hex", "mapped"]),
       st.sampled_from(["http", "https", "HTTP", "ws"]))
def test_url_guard_blocks_every_spelling_of_internal_addresses(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address, form: str, scheme: str) -> None:
    if ip.version == 4:
        host = {"dotted": str(ip), "int": str(int(ip)), "hex": hex(int(ip)),
                "mapped": f"[::ffff:{ip}]"}[form]
    else:
        host = f"[{ip}]"
    url = f"{scheme}://{host}/admin"
    assert UrlGuard().check_url(url), url
    assert UrlGuard().check_arguments({"u": f"see {url} now"})


@given(st.text(max_size=60))
def test_parse_ip_never_crashes(text: str) -> None:
    parse_ip(text)


SCHEMA = st.recursive(
    st.fixed_dictionaries({}, optional={
        "type": st.sampled_from(["string", "integer", "object", "array", "number", "boolean"]),
        "pattern": st.sampled_from(["^a+$", "(a+)+$", "[", "^(a|a)*$", "x"]),
        "$ref": st.sampled_from(["#", "#/defs/x", "http://169.254.169.254/x", "file:///etc/passwd",
                                 "urn:x"]),
        "maxLength": st.integers(-1, 10),
    }),
    lambda inner: st.fixed_dictionaries({"type": st.just("object")}, optional={
        "properties": st.dictionaries(st.text(max_size=5), inner, max_size=3),
        "items": inner, "anyOf": st.lists(inner, max_size=3), "defs": st.dictionaries(
            st.just("x"), inner, max_size=1)}),
    max_leaves=10,
)


@given(SCHEMA, ARGS)
def test_validator_only_fails_cleanly(schema: dict[str, Any], args: dict[str, Any]) -> None:
    v = ArgumentValidator(max_argument_bytes=20_000)
    try:
        v.check_shape(args)
        v.validate("k", schema, args)
    except ValidationFailure:
        pass


RULE = st.fixed_dictionaries({
    "tools": st.lists(st.sampled_from(["*", "fs__*", "fs__read", "*__delete*", "[a-z]*"]),
                      min_size=1, max_size=3),
    "effect": st.sampled_from(["allow", "deny"]),
    "principals": st.lists(st.sampled_from(["*", "alice", "group:dev"]), min_size=1,
                           max_size=2),
}, optional={
    "deny_args": st.dictionaries(st.sampled_from(["path", "*"]),
                                 st.lists(st.sampled_from(["\\.\\.", "/etc/", "^/"]),
                                          min_size=1, max_size=2), max_size=1),
})


@given(st.lists(RULE, max_size=4), st.text(max_size=40), ARGS)
def test_policy_never_crashes(rules: list[dict[str, Any]], tool: str,
                              args: dict[str, Any]) -> None:
    engine = PolicyEngine(PolicyConfig.model_validate({"default": "deny", "rules": rules}))
    engine.can_see("alice", tool)
    engine.check_call("alice", tool, args)


@given(st.dictionaries(st.sampled_from(["upstreams", "policy", "server", "auth", "limits",
                                        "dlp", "ssrf", "flows", "bogus"]), JSON, max_size=5))
@settings(max_examples=60)
def test_config_loader_rejects_garbage_cleanly(tmp_path_factory: pytest.TempPathFactory,
                                               raw: dict[str, Any]) -> None:
    path = tmp_path_factory.mktemp("cfg") / "g.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    try:
        load_config(path)
    except (ConfigError, ValueError):
        pass
