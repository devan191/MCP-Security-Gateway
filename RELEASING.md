# Releasing

The version lives in `src/mcp_gateway/__init__.py`. `server.json` and `CHANGELOG.md` must match
it, which `tests/test_release.py` checks.

## Publish a new version

```bash
uv run python scripts/bump_version.py 0.2.0   # sets the version everywhere, dates the changelog
# write what changed under "## 0.2.0" in CHANGELOG.md, then:
git commit -am "Release 0.2.0"
git tag v0.2.0
git push origin main v0.2.0
```

Pushing the tag runs `.github/workflows/release.yml`. It checks the tag matches the code, runs
the tests, uploads to PyPI, publishes `server.json` to the MCP Registry and makes a GitHub
release. A published version can't be replaced, so a fix goes out as the next version (0.2.1).
Keep new work under a `## Unreleased` heading in the changelog until you release it.

## One-time setup

Already done for this repository; kept here for reference.

1. Create a PyPI account and turn on two-factor sign-in.
2. On PyPI, add a "pending trusted publisher" for the project `mcp-security-gateway`: owner
   `devan191`, repository `MCP-Security-Gateway`, workflow `release.yml`, environment `pypi`.
3. In the GitHub repository, create an environment called `pypi` (Settings > Environments). If
   you limit which branches and tags may deploy to it, allow tags matching `v*`.

The MCP Registry needs no setup: the workflow signs in with the repository's GitHub identity, and
the registry checks the `mcp-name` comment at the top of `README.md` against `server.json`.

## Why the README matters

`README.md` is the page PyPI shows, so keep it for users. Maintainer notes belong here or in
`CONTRIBUTING.md`. PyPI only updates the page when a new version is uploaded.
