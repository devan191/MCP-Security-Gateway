from pathlib import Path

import pytest

from mcp_gateway.config import ConfigError, GatewayConfig, UpstreamConfig, load_config


def test_env_substitution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOTES_TOKEN", "s3cret")
    cfg_file = tmp_path / "gw.yaml"
    cfg_file.write_text(
        "upstreams:\n"
        "  - name: notes\n"
        "    command: python\n"
        "    env: {TOKEN: '${NOTES_TOKEN}', REGION: '${REGION:-eu}'}\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.upstreams[0].env == {"TOKEN": "s3cret", "REGION": "eu"}


def test_missing_env_is_an_error(tmp_path: Path) -> None:
    cfg_file = tmp_path / "gw.yaml"
    cfg_file.write_text("database_url: ${DEFINITELY_NOT_SET_123}\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg_file)


def test_missing_file() -> None:
    with pytest.raises(ConfigError):
        load_config("does/not/exist.yaml")


@pytest.mark.parametrize("name", ["Bad", "a__b", "1abc", "x" * 40])
def test_bad_upstream_names(name: str) -> None:
    with pytest.raises(ValueError):
        UpstreamConfig(name=name, command="python")


def test_http_upstream_must_be_https_unless_local() -> None:
    UpstreamConfig(name="ok", transport="http", url="https://mcp.example.com/mcp")
    UpstreamConfig(name="local", transport="http", url="http://localhost:9000/mcp")
    with pytest.raises(ValueError):
        UpstreamConfig(name="bad", transport="http", url="http://mcp.example.com/mcp")


def test_duplicate_upstreams_rejected() -> None:
    with pytest.raises(ValueError):
        GatewayConfig(upstreams=[
            UpstreamConfig(name="a", command="x"), UpstreamConfig(name="a", command="y"),
        ])


def test_example_config_loads(monkeypatch: pytest.MonkeyPatch) -> None:
    example = Path(__file__).parent.parent / "gateway.example.yaml"
    if not example.exists():
        pytest.skip("example config not written yet")
    monkeypatch.setenv("GATEWAY_JWT_SECRET", "x" * 32)
    load_config(example)
