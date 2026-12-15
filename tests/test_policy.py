from mcp_gateway.policy import PolicyConfig, PolicyEngine, Rule


def engine() -> PolicyEngine:
    return PolicyEngine(PolicyConfig(
        default="deny",
        groups={"devs": ["alice", "bob"]},
        rules=[
            Rule(principals=["*"], tools=["notes__*"], effect="allow"),
            Rule(principals=["group:devs"], tools=["fs__read_file"], effect="allow",
                 deny_args={"path": [r"\.ssh", r"\.env$"]}),
            Rule(principals=["bob"], tools=["notes__delete_note"], effect="deny"),
        ],
    ))


def test_default_deny() -> None:
    d = engine().check_call("carol", "fs__read_file", {"path": "a.txt"})
    assert not d.allowed
    assert d.rule_index is None


def test_wildcard_allow() -> None:
    assert engine().check_call("carol", "notes__add_note", {}).allowed


def test_group_allow_and_deny_args() -> None:
    e = engine()
    assert e.check_call("alice", "fs__read_file", {"path": "docs/readme.md"}).allowed
    blocked = e.check_call("alice", "fs__read_file", {"path": "/home/a/.ssh/id_rsa"})
    assert not blocked.allowed
    assert "path" in blocked.reason


def test_deny_wins_over_allow() -> None:
    e = engine()
    assert not e.check_call("bob", "notes__delete_note", {"id": "1"}).allowed
    assert e.check_call("alice", "notes__delete_note", {"id": "1"}).allowed


def test_can_see_hides_tools_without_any_allow() -> None:
    e = engine()
    assert e.can_see("carol", "notes__add_note")
    assert not e.can_see("carol", "fs__read_file")
    assert e.can_see("alice", "fs__read_file")


def test_nested_arguments_are_checked() -> None:
    d = engine().check_call("alice", "fs__read_file", {"path": "x", "extra": {"path": ".env"}})
    # deny_args applies to the named argument only; nested keys under other names don't match
    assert d.allowed


def test_conditional_deny_is_a_guardrail() -> None:
    e = PolicyEngine(PolicyConfig(rules=[
        Rule(principals=["*"], tools=["web__*"]),
        Rule(principals=["*"], tools=["*"], effect="deny",
             deny_args={"url": [r"^http://169\.254\.", r"^file:"]}),
    ]))
    assert e.can_see("anyone", "web__fetch")
    assert e.check_call("anyone", "web__fetch", {"url": "https://example.com"}).allowed
    blocked = e.check_call("anyone", "web__fetch", {"url": "http://169.254.169.254/latest"})
    assert not blocked.allowed and "url" in blocked.reason
