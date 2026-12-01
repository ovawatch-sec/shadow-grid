"""Upstream-proxy routing, fail-closed proxy enforcement and the request-rate cap."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from models import ToolCategory
from tools.base import BaseTool, RunResult
from tools.registry import REGISTRY

PROXY = "http://127.0.0.1:8081"
PROXY_ENV = ("SHADOWGRID_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
             "SHADOWGRID_REQUIRE_PROXY", "SHADOWGRID_MAX_RPS", "SHADOWGRID_SCOPE")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in PROXY_ENV:
        monkeypatch.delenv(var, raising=False)


class _StubTool(BaseTool):
    name = "stub"
    binary_name = None
    category = ToolCategory.HTTP

    async def run(self, domain, out_dir, data_dir, wordlist, extra) -> RunResult:
        return RunResult("", "", 0, 0)

    def parse(self, result: RunResult, domain: str) -> list[dict]:
        return []


def _tool(tmp_path: Path, cls: type[BaseTool] = _StubTool) -> BaseTool:
    tool = cls(tmp_path, tmp_path)
    tool._request_headers = {"User-Agent": "ShadowGrid/3.1", "X-HackerOne-Research": "me"}
    tool._credential_headers = {}
    tool._credential_hosts = []
    tool._credentials_withheld = False
    tool._scan_id = "scan"
    return tool


async def _captured_commands(tool: BaseTool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                             files: dict[str, str]) -> list[list[str]]:
    """Run a tool with _exec stubbed out and return every command it tried to spawn."""
    for name, body in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(body)
    commands: list[list[str]] = []

    async def fake_exec(cmd, timeout=None, **_kw):
        commands.append([str(part) for part in cmd])
        return RunResult("", "", 0, 0)

    monkeypatch.setattr(tool, "_exec", fake_exec)
    await tool.run("example.com", tmp_path, tmp_path, None, {"request_headers": tool._request_headers})
    return commands


# ── proxy helpers ──────────────────────────────────────────────────────────────

def test_no_proxy_adds_no_flags(tmp_path: Path) -> None:
    tool = _tool(tmp_path)
    assert tool._proxy_args("-proxy") == []


def test_proxy_url_prefers_shadowgrid_proxy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://other:1")
    monkeypatch.setenv("SHADOWGRID_PROXY", PROXY)
    tool = _tool(tmp_path)
    assert tool._proxy_args("-x") == ["-x", PROXY]
    assert tool._proxy_args("--proxy", strip_scheme=True) == ["--proxy", "127.0.0.1:8081"]


@pytest.mark.parametrize("name", ["naabu", "tlsx"])
def test_raw_socket_tools_refused_when_proxy_required(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str,
) -> None:
    monkeypatch.setenv("SHADOWGRID_PROXY", PROXY)
    monkeypatch.setenv("SHADOWGRID_REQUIRE_PROXY", "1")
    tool = REGISTRY[name](tmp_path, tmp_path)
    assert "proxy" in (tool.availability_error() or "").lower()


def test_require_proxy_without_proxy_refuses_everything(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setenv("SHADOWGRID_REQUIRE_PROXY", "1")
    assert "no proxy is configured" in (_tool(tmp_path).availability_error() or "")


@pytest.mark.parametrize("name, flag", [
    ("httpx", "-http-proxy"),
    ("katana", "-proxy"),
    ("nuclei", "-proxy"),
    ("cve_check", "-proxy"),
    ("ffuf", "-x"),
    ("wafw00f", "--proxy"),
    ("whatweb", "--proxy"),
    ("subdomain_takeover", "-proxy"),
])
async def test_http_binaries_receive_the_proxy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, flag: str,
) -> None:
    monkeypatch.setenv("SHADOWGRID_PROXY", PROXY)
    tool = _tool(tmp_path, REGISTRY[name])
    commands = await _captured_commands(tool, tmp_path, monkeypatch, {
        "alive_urls.txt": "https://app.example.com/\n",
        "alive_subdomains.txt": "app.example.com\n",
        "subdomains_merged.txt": "app.example.com\n",
        "probe_candidates.txt": "app.example.com\n",
        "wordlists/content.txt": "admin\n",
    })
    assert commands, f"{name} spawned nothing"
    for cmd in commands:
        if cmd[0] == "subzy":
            pytest.fail("subzy cannot be proxied and must not run when a proxy is configured")
        assert flag in cmd, f"{name}: {cmd}"
        assert cmd[cmd.index(flag) + 1] in (PROXY, "127.0.0.1:8081")
        assert any("X-HackerOne-Research" in part for part in cmd), f"{name} dropped the header"


async def test_client_session_is_proxied(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHADOWGRID_PROXY", PROXY)
    async with _tool(tmp_path)._client_session() as session:
        assert str(session._default_proxy) == PROXY


# ── rate cap ───────────────────────────────────────────────────────────────────

def test_pd_rate_args(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = _tool(tmp_path)
    assert tool._pd_rate_args() == []
    assert tool._pd_rate_args(20) == ["-rate-limit", "20"]
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "3")
    assert tool._pd_rate_args() == ["-rate-limit", "3"]
    assert tool._pd_rate_args(2) == ["-rate-limit", "2"]
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "0.2")
    assert tool._pd_rate_args() == ["-rate-limit-minute", "12"]


def test_ffuf_rate_args(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = _tool(tmp_path)
    assert tool._ffuf_rate_args(25) == ["-rate", "25", "-t", "10"]
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "2")
    assert tool._ffuf_rate_args(25) == ["-rate", "2", "-t", "10"]
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "0.5")
    assert tool._ffuf_rate_args(25) == ["-t", "1", "-p", "2.00"]


@pytest.mark.parametrize("name", ["wafw00f", "gowitness"])
def test_unthrottleable_tools_refused_under_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str,
) -> None:
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "2")
    assert "SHADOWGRID_MAX_RPS" in (REGISTRY[name](tmp_path, tmp_path).availability_error() or "")


async def test_nuclei_is_capped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "2")
    tool = _tool(tmp_path, REGISTRY["nuclei"])
    commands = await _captured_commands(tool, tmp_path, monkeypatch,
                                        {"alive_urls.txt": "https://app.example.com/\n"})
    for cmd in commands:
        assert cmd[cmd.index("-rate-limit") + 1] == "2"


async def test_client_session_paces_requests(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from aiohttp import web

    async def ok(_request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", ok)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setenv("SHADOWGRID_MAX_RPS", "10")
        async with _tool(tmp_path)._client_session() as session:
            async def hit():
                async with session.get(f"http://127.0.0.1:{port}/") as response:
                    await response.read()
            start = time.monotonic()
            await asyncio.gather(*(hit() for _ in range(5)))
            # 5 requests at 10 rps: starts at 0, .1, .2, .3, .4
            assert time.monotonic() - start >= 0.38
    finally:
        await runner.cleanup()


def test_ffuf_calibration_dropped_under_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # ffuf's -ac probes go out as an unthrottled burst that -rate/-p do not govern.
    tool = _tool(tmp_path)
    assert tool._ffuf_calibration_args() == ["-ac"]
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "2")
    assert tool._ffuf_calibration_args() == []


async def test_execute_waits_one_interval_under_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Back-to-back tools must not put their requests closer together than the cap.
    monkeypatch.setenv("SHADOWGRID_MAX_RPS", "5")
    start = time.monotonic()
    await _tool(tmp_path).execute("example.com", "s", "p", extra={})
    assert time.monotonic() - start >= 0.19


async def test_katana_skips_empty_url_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Nothing to crawl: katana must not be spawned at all.
    tool = _tool(tmp_path, REGISTRY["katana"])
    commands = await _captured_commands(tool, tmp_path, monkeypatch, {"alive_urls.txt": "\n"})
    assert commands == []


# ── scope allowlist ────────────────────────────────────────────────────────────

from scope_allowlist import host_in_scope  # noqa: E402


@pytest.mark.parametrize("value, allow, oos, expected", [
    ("app.example.com", ["app.example.com"], [], True),
    ("other.example.com", ["app.example.com"], [], False),
    ("example.com", ["*.example.com"], [], True),
    ("a.b.example.com", ["*.example.com"], [], True),
    ("https://a.example.com:8443/x?y=1", ["*.example.com"], [], True),
    ("evil-example.com", ["*.example.com"], [], False),
    # an exact allowlist entry beats an out-of-scope wildcard (scope-guard parity)
    ("app.example.com", ["app.example.com"], ["*.example.com"], True),
    ("cdn.example.com", ["*.example.com"], ["cdn.example.com"], False),
    ("", ["*.example.com"], [], False),
    ("anything.org", [], [], True),
])
def test_host_in_scope(value: str, allow: list[str], oos: list[str], expected: bool) -> None:
    assert host_in_scope(value, allow, oos) is expected


def test_engine_handoff_respects_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    from scan_engine import _matches_oos, _unique_sorted_hosts
    monkeypatch.setenv("SHADOWGRID_SCOPE", "app.example.com *.api.example.com")
    hosts = ["app.example.com", "admin.example.com", "v1.api.example.com", "example.com"]
    assert _unique_sorted_hosts(hosts, "example.com", []) == ["app.example.com", "v1.api.example.com"]
    # an OOS wildcard still beats a wildcard allowlist entry; only exact entries override it
    assert _unique_sorted_hosts(hosts, "example.com", ["*.example.com"]) == ["app.example.com"]
    assert _matches_oos("https://admin.example.com/", []) is True
    monkeypatch.delenv("SHADOWGRID_SCOPE")
    assert _matches_oos("https://admin.example.com/", []) is False


async def test_validate_urls_drops_out_of_scope(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHADOWGRID_SCOPE", "app.example.com")
    tool = _tool(tmp_path)
    monkeypatch.setattr("tools.base.shutil.which", lambda _name: None)  # no prober: returns input
    kept = await tool._validate_urls(
        ["https://app.example.com/a", "https://old.example.com/b"], tmp_path, "t")
    assert kept == ["https://app.example.com/a"]


async def test_client_session_blocks_out_of_scope_and_redirects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from aiohttp import ClientError, web
    from tools.base import OutOfScopeError

    hits: list[str] = []

    async def ok(request):
        hits.append(request.path)
        return web.Response(text="ok")

    async def bounce(_request):
        raise web.HTTPFound("http://not-allowed.invalid/")

    app = web.Application()
    app.router.add_get("/", ok)
    app.router.add_get("/bounce", bounce)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setenv("SHADOWGRID_SCOPE", "127.0.0.1")
        async with _tool(tmp_path)._client_session() as session:
            async with session.get(f"http://127.0.0.1:{port}/") as response:
                assert response.status == 200
            with pytest.raises(OutOfScopeError):
                await session.get(f"http://localhost:{port}/")
            with pytest.raises(ClientError):  # the redirect target is refused before it is sent
                await session.get(f"http://127.0.0.1:{port}/bounce")
        assert hits == ["/"]
    finally:
        await runner.cleanup()


@pytest.mark.parametrize("name, flag", [
    ("httpx", "-follow-host-redirects"),
    ("katana", "-cs"),
    ("whatweb", "--follow-redirect=never"),
    ("nuclei", "-follow-host-redirects"),
])
async def test_binaries_stay_on_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, flag: str,
) -> None:
    monkeypatch.setenv("SHADOWGRID_SCOPE", "app.example.com")
    tool = _tool(tmp_path, REGISTRY[name])
    commands = await _captured_commands(tool, tmp_path, monkeypatch, {
        "alive_urls.txt": "https://app.example.com/\n",
        "probe_candidates.txt": "app.example.com\n",
    })
    assert commands and all(flag in cmd for cmd in commands), commands
    assert all("-follow-redirects" not in cmd for cmd in commands)


async def test_vhost_refused_without_wildcard_scope(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHADOWGRID_SCOPE", "app.example.com")
    tool = _tool(tmp_path, REGISTRY["vhost"])
    result = await tool.run("example.com", tmp_path, tmp_path, None, {})
    assert "not in the scope allowlist" in result.stderr


def test_seed_domain_is_always_a_candidate(tmp_path: Path) -> None:
    from scan_engine import _write_merged_subdomains
    path, count = _write_merged_subdomains("app.example.com", [], tmp_path, [])
    assert count == 1 and path.read_text().split() == ["app.example.com"]
    # ...unless it is itself out of scope
    _, count = _write_merged_subdomains("app.example.com", [], tmp_path, ["app.example.com"])
    assert count == 0


async def test_exec_does_not_inherit_stdin(tmp_path: Path) -> None:
    # `cat` with no args reads stdin; it must see EOF immediately, never the caller's stdin.
    tool = _tool(tmp_path)
    result = await asyncio.wait_for(tool._exec(["cat"], timeout=10), timeout=10)
    assert result.returncode == 0 and result.stdout == ""



# ── crawler scope regexes (katana) ─────────────────────────────────────────────

import re  # noqa: E402

from scope_allowlist import crawl_scope_regexes  # noqa: E402


def _crawlable(url: str, regexes: tuple[str, str | None]) -> bool:
    allow, deny = regexes
    return bool(re.search(allow, url)) and not (deny and re.search(deny, url))


def test_crawl_scope_regexes_follow_the_allowlist() -> None:
    regexes = crawl_scope_regexes(["app.example.com", "*.api.example.com"], ["internal.api.example.com"])
    assert regexes is not None
    assert _crawlable("https://app.example.com/x", regexes)
    assert _crawlable("https://v1.api.example.com:8443/y?z", regexes)
    assert _crawlable("https://api.example.com", regexes)
    assert not _crawlable("https://internal.api.example.com/", regexes)
    assert not _crawlable("https://other.example.com/", regexes)
    assert not _crawlable("https://app.example.com.evil.net/", regexes)
    assert not _crawlable("https://app.example.com@evil.net/", regexes)


def test_crawl_scope_exact_entry_beats_oos_wildcard() -> None:
    # SCOPE app.example.com / OOS *.example.com: the OOS wildcard is dropped, because
    # only the exact (winning) entry can match beneath it.
    regexes = crawl_scope_regexes(["app.example.com"], ["*.example.com"])
    assert regexes is not None and regexes[1] is None
    assert _crawlable("https://app.example.com/", regexes)
    assert not _crawlable("https://www.example.com/", regexes)


def test_crawl_scope_inexpressible_falls_back() -> None:
    # exact entry under an OOS wildcard that also overlaps an allowlist wildcard
    assert crawl_scope_regexes(["app.example.com", "*.example.com"], ["*.example.com"]) is None


async def test_katana_falls_back_to_fqdn(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHADOWGRID_SCOPE", "app.example.com *.example.com")
    tool = _tool(tmp_path, REGISTRY["katana"])
    tool._oos = ["*.example.com"]
    assert tool._crawl_scope_args() == ["-fs", "fqdn"]


def test_installed_aiohttp_supports_session_proxy() -> None:
    # ClientSession(proxy=) arrived in aiohttp 3.11; with an older pin every
    # proxied aiohttp tool would raise TypeError the moment a proxy is set.
    import inspect

    import aiohttp
    assert "proxy" in inspect.signature(aiohttp.ClientSession.__init__).parameters
