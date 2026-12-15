from mcp_gateway.pinning import PinRecord, PinStatus, decide_pin, fingerprint


def rec(fp: str, status: PinStatus = PinStatus.APPROVED) -> PinRecord:
    return PinRecord("u", "t", fp, status, "clean", 0.0, {})


def test_fingerprint_is_stable_and_sensitive() -> None:
    a = fingerprint("t", "desc", {"type": "object", "properties": {"x": {"type": "string"}}})
    b = fingerprint("t", "desc", {"properties": {"x": {"type": "string"}}, "type": "object"})
    c = fingerprint("t", "desc!", {"type": "object", "properties": {"x": {"type": "string"}}})
    assert a == b
    assert a != c


def test_tofu_approves_clean_new_tool() -> None:
    d = decide_pin(existing=None, new_fingerprint="f", scan_verdict="clean", mode="tofu")
    assert d.status is PinStatus.APPROVED


def test_manual_holds_new_tool() -> None:
    d = decide_pin(existing=None, new_fingerprint="f", scan_verdict="clean", mode="manual")
    assert d.status is PinStatus.PENDING


def test_flagged_new_tool_held_in_any_mode() -> None:
    for verdict in ("suspicious", "malicious"):
        d = decide_pin(existing=None, new_fingerprint="f", scan_verdict=verdict, mode="tofu")
        assert d.status is PinStatus.PENDING


def test_unchanged_keeps_status() -> None:
    d = decide_pin(existing=rec("f", PinStatus.REJECTED), new_fingerprint="f",
                   scan_verdict="clean", mode="tofu")
    assert d.status is PinStatus.REJECTED
    assert not d.changed


def test_rug_pull_is_held() -> None:
    d = decide_pin(existing=rec("old"), new_fingerprint="new", scan_verdict="clean", mode="tofu")
    assert d.status is PinStatus.PENDING
    assert d.changed
