"""
tools/base.py — BaseTool contract.

To add a new tool:
1. Create a file in the appropriate category folder.
2. Subclass BaseTool.
3. Set name, category, description, requires_root.
4. Implement run() — call self._exec() or self._exec_stdin().
5. Implement parse() — convert raw stdout/file lines → list[dict].
6. Register in tools/registry.py.

That's it. No other files need to change.
"""
from __future__ import annotations
import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

import aiohttp
import process_registry
from models import ToolCategory, ToolResult
from request_config import headers_for_host, host_allows_credentials
from scope_allowlist import crawl_scope_regexes, host_in_scope, scope_allowlist

logger = logging.getLogger(__name__)

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# HTTP statuses that mean the resource is gone. A URL that resolves but returns
# one of these is treated as "no longer valid" during URL validation.
URL_GONE_STATUS = {404, 410}


class OutOfScopeError(aiohttp.ClientError):
    """Raised before a request to a host outside SHADOWGRID_SCOPE is sent. Subclasses
    aiohttp.ClientError so the tools' existing error handling skips the URL."""


def clean_tool_output(value: str) -> str:
    """Normalize CLI stderr/stdout snippets before showing them in the UI."""
    return ANSI_RE.sub("", value or "").strip()


class RunResult:
    """Thin wrapper around subprocess output."""
    def __init__(self, stdout: str, stderr: str, returncode: int, elapsed: float):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.elapsed = elapsed
        self.lines = [l.strip() for l in stdout.splitlines() if l.strip()]


class BaseTool(ABC):
    name: str = ""
    # Override when the registry name is not the executable name, e.g. dns_records -> dig.
    # Set to None only for tools that do not require a local binary.
    binary_name: str | None = ""
    category: ToolCategory = ToolCategory.SUBDOMAIN
    description: str = ""
    requires_root: bool = False
    parallel_group: str = ""   # tools with the same group run in parallel
    # Active-testing tools are never included in an "all tools" selection: they
    # send payloads and must be chosen deliberately for an authorised target.
    opt_in: bool = False
    # False for tools that open raw TCP/TLS/DNS connections to the target (port
    # scanners, TLS grabbers). They cannot be routed through an HTTP proxy, so
    # they are refused when SHADOWGRID_REQUIRE_PROXY is set.
    proxyable: bool = True
    # False for tools that cannot be throttled (no rate/delay flag, or a browser
    # that loads arbitrary sub-resources). They are refused when
    # SHADOWGRID_MAX_RPS is set rather than allowed to exceed it.
    rate_limitable: bool = True

    def __init__(self, output_dir: Path, data_dir: Path):
        self.output_dir = output_dir
        self.data_dir = data_dir

    # ── Public API ────────────────────────────────────────────────
    def availability_error(self) -> str | None:
        """Return None when runnable, otherwise a human-readable skip reason."""
        binary = self.binary_name if self.binary_name != "" else self.name
        if self.proxy_required() and not self.proxyable:
            return ("Cannot be routed through an HTTP proxy, and SHADOWGRID_REQUIRE_PROXY is set "
                    "(it would contact the target directly)")
        if self.max_rps() and not self.rate_limitable:
            return "Cannot be throttled, and SHADOWGRID_MAX_RPS is set (it would exceed the request-rate cap)"
        if self.proxy_required() and not self.proxy_url():
            return "SHADOWGRID_REQUIRE_PROXY is set but no proxy is configured (SHADOWGRID_PROXY)"
        if binary is None:
            return None
        if shutil.which(binary) is None:
            return f"Required binary not found: {binary}"
        return None

    def is_available(self) -> bool:
        """Return True if the tool and its required local dependencies exist."""
        return self.availability_error() is None

    async def execute(
        self,
        domain: str,
        scan_id: str,
        project_id: str,
        oos: list[str] | None = None,
        wordlist: str | None = None,
        extra: dict | None = None,
    ) -> ToolResult:
        """
        Top-level execute: calls run(), then parse(), then wraps in ToolResult.
        Handles timing, error capture, and OOS filtering automatically.
        """
        unavailable = self.availability_error()
        if unavailable:
            return ToolResult(
                scan_id=scan_id, project_id=project_id,
                tool=self.name, category=self.category, domain=domain,
                error=unavailable,
            )

        # Expose the scan id to the subprocess helpers so spawned tool processes
        # can be registered for cancellation.
        self._scan_id = scan_id
        # Broadcast-safe headers go to every target. Credential headers are
        # attached per host, only for hosts the operator explicitly allowed.
        self._request_headers = dict((extra or {}).get("request_headers") or {})
        self._credential_headers = dict((extra or {}).get("credential_headers") or {})
        self._credential_hosts = list((extra or {}).get("credential_hosts") or [])
        self._credentials_withheld = False
        self._oos = list(oos or [])

        domain_out = self.output_dir / domain
        domain_out.mkdir(parents=True, exist_ok=True)

        # Under a rate cap tools run back to back; without a gap the previous tool's
        # last request and this tool's first can land closer than the cap allows.
        if self.max_rps():
            await asyncio.sleep(self._min_interval())

        t0 = time.monotonic()
        try:
            run = await self.run(domain, domain_out, data_dir=self.data_dir,
                                 wordlist=wordlist, extra=extra or {})
            data = self.parse(run, domain)
            if oos:
                data = self._filter_oos(data, oos)
        except Exception as exc:
            logger.exception(f"{self.name} failed on {domain}")
            data, run = [], RunResult("", str(exc), 1, 0.0)

        elapsed = time.monotonic() - t0
        error = ""
        if run.returncode != 0:
            error = clean_tool_output(run.stderr or f"{self.name} exited with code {run.returncode}")[:2000]
            error = self._redact_sensitive_text(error)
            # A non-zero exit (e.g. a timeout) frequently still leaves usable partial
            # output on disk — amass and the URL tools write incrementally. If parse()
            # recovered rows, treat the run as a partial success so downstream phases
            # continue from what we have instead of discarding it.
            if data:
                logger.warning(
                    "%s exited non-zero but produced %d partial result(s) on %s — keeping them",
                    self.name, len(data), domain,
                )
                error = ""

        return ToolResult(
            scan_id=scan_id, project_id=project_id,
            tool=self.name, category=self.category, domain=domain,
            notice=self._credential_note(),
            data=data, count=len(data), elapsed_s=round(elapsed, 2),
            error=error,
        )

    # ── Must implement ────────────────────────────────────────────
    @abstractmethod
    async def run(self, domain: str, out_dir: Path,
                  data_dir: Path, wordlist: str | None, extra: dict) -> RunResult:
        """Run the underlying tool and return raw output."""

    @abstractmethod
    def parse(self, result: RunResult, domain: str) -> list[dict[str, Any]]:
        """
        Convert raw tool output → list of dicts.
        Each dict must have at least one identifying key.
        Add as many fields as the tool provides — they are all stored.
        """

    # ── Helpers available to all tools ───────────────────────────
    async def _exec(self, cmd: list[str], timeout: int = 600) -> RunResult:
        logger.info("[%s] %s", self.name, " ".join(self._redacted_cmd(cmd)))
        return await self._run_proc(cmd, None, timeout)

    async def _exec_stdin(self, cmd: list[str], stdin_text: str, timeout: int = 600) -> RunResult:
        logger.info("[%s] (stdin) %s", self.name, " ".join(self._redacted_cmd(cmd)))
        return await self._run_proc(cmd, stdin_text, timeout)

    @staticmethod
    def _redacted_cmd(cmd: list[str]) -> list[str]:
        """Hide assessment header values and credentials from subprocess logs."""
        redacted: list[str] = []
        hide_next = False
        sensitive_flags = {
            "-H", "--header", "--headers", "--chrome-header",
            "--api-token", "-token",
        }
        for item in (str(part) for part in cmd):
            if hide_next:
                redacted.append("<redacted>")
                hide_next = False
            else:
                redacted.append(item)
                hide_next = item in sensitive_flags
        return redacted

    def _header_args(self, flag: str = "-H", hosts: Iterable[str] | None = None) -> list[str]:
        """Return repeated CLI header arguments for the current assessment.

        A list-driven binary sends one header set to every target it is given,
        so credential headers are included only when ``hosts`` is supplied and
        every one of those hosts is on the operator's allowlist. Callers that
        cannot name their targets get broadcast-safe headers only — a session
        token is never sprayed across a discovered host list.
        """
        headers = dict(getattr(self, "_request_headers", {}))
        credentials = getattr(self, "_credential_headers", {})
        if credentials and hosts is not None:
            allowlist = getattr(self, "_credential_hosts", [])
            targets = [host for host in hosts if host]
            if targets and all(host_allows_credentials(host, allowlist) for host in targets):
                headers.update(credentials)
            else:
                self._credentials_withheld = True
        elif credentials:
            self._credentials_withheld = True
        args: list[str] = []
        for name, value in headers.items():
            args.extend([flag, f"{name}: {value}"])
        return args

    def _headers_for_host(self, host: str | None) -> dict[str, str]:
        """Return the header set for a single host, including allowed credentials."""
        return headers_for_host(
            getattr(self, "_request_headers", {}),
            getattr(self, "_credential_headers", {}),
            host,
            getattr(self, "_credential_hosts", []),
        )

    @staticmethod
    def _host_of(value: str) -> str:
        """Return the lowercase hostname of a URL or host:port string."""
        candidate = (value or "").strip()
        if not candidate:
            return ""
        if "://" in candidate:
            return (urlparse(candidate).hostname or "").lower()
        candidate = candidate.split("/", 1)[0]
        if candidate.count(":") == 1 and not candidate.endswith(":"):
            candidate = candidate.rsplit(":", 1)[0]
        return candidate.strip("[]").lower()

    def _hosts_in(self, values: Iterable[str]) -> list[str]:
        """Return the unique hostnames covered by a list of URLs or hosts."""
        return list(dict.fromkeys(filter(None, (self._host_of(value) for value in values))))

    def _credential_note(self) -> str:
        """Describe withheld credentials so a degraded auth run is never silent."""
        if not getattr(self, "_credentials_withheld", False):
            return ""
        return (
            "Credential headers were withheld: one or more targets are outside the "
            "scan's credential_hosts allowlist"
        )

    # ── upstream intercepting-proxy support ─────────────────────────────────
    # Some programmes require every request to a target to traverse an intercepting
    # proxy (Caido/Burp/ZAP) so the full request history is kept as evidence and a
    # mandatory research header can be audited on the wire. Target-facing tools take
    # the proxy as an explicit flag (the Go tools honour HTTP_PROXY inconsistently);
    # third-party API lookups (crt.sh, Shodan, archives) are not proxied. None of the
    # wired tools verifies TLS, so the proxy's own CA needs no extra flag.
    @staticmethod
    def proxy_url() -> str:
        """The configured upstream proxy, or '' when none is set."""
        for var in ("SHADOWGRID_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            value = (os.environ.get(var) or "").strip()
            if value:
                return value
        return ""

    @staticmethod
    def proxy_required() -> bool:
        """True when target traffic must never leave unproxied."""
        return (os.environ.get("SHADOWGRID_REQUIRE_PROXY") or "").strip() not in ("", "0", "false")

    def _proxy_args(self, flag: str = "-proxy", *, strip_scheme: bool = False) -> list[str]:
        """Return the CLI proxy argument, or [] when no proxy is configured.

        The flag differs per tool: nuclei/katana ``-proxy``, pd-httpx ``-http-proxy``,
        ffuf ``-x``, wafw00f/wpscan ``--proxy``, whatweb ``--proxy host:port``
        (``strip_scheme``), gowitness ``--chrome-proxy``.
        """
        proxy = self.proxy_url()
        if not proxy:
            return []
        if strip_scheme:
            proxy = urlparse(proxy).netloc or proxy
        return [flag, proxy]

    # ── request-rate cap ─────────────────────────────────────────────────────
    # SHADOWGRID_MAX_RPS caps each tool's request rate (may be fractional, e.g. 0.2).
    # Tools run one after another under a cap (see scan_engine), so the per-tool
    # cap is also the scan-wide cap.
    @staticmethod
    def max_rps() -> float:
        """The configured requests-per-second cap, or 0.0 when uncapped."""
        raw = (os.environ.get("SHADOWGRID_MAX_RPS") or "").strip()
        try:
            value = float(raw) if raw else 0.0
        except ValueError:
            logger.warning("ignoring malformed SHADOWGRID_MAX_RPS=%r", raw)
            return 0.0
        return value if value > 0 else 0.0

    def _pd_rate_args(self, default: int | None = None) -> list[str]:
        """Rate-limit flags for ProjectDiscovery tools (nuclei, pd-httpx, katana).

        Uses requests-per-minute below 1 rps, since ``-rl`` only takes integers.
        ``default`` is the tool's own rate when no cap is configured.
        """
        cap = self.max_rps()
        if not cap:
            return ["-rate-limit", str(default)] if default else []
        if default:
            cap = min(cap, float(default))
        if cap >= 1:
            return ["-rate-limit", str(int(cap))]
        return ["-rate-limit-minute", str(max(1, int(cap * 60)))]

    def _ffuf_rate_args(self, default: int) -> list[str]:
        """ffuf rate flags: ``-rate`` per second, or one thread with a delay below 1 rps."""
        cap = self.max_rps()
        if not cap:
            return ["-rate", str(default), "-t", "10"]
        if cap >= 1:
            return ["-rate", str(int(min(cap, default))), "-t", "10"]
        return ["-t", "1", "-p", f"{1 / cap:.2f}"]

    def _ffuf_calibration_args(self) -> list[str]:
        """``-ac`` auto-calibration, except under a rate cap: ffuf sends its calibration
        probes as an unthrottled burst that neither ``-rate`` nor ``-p`` governs."""
        return [] if self.max_rps() else ["-ac"]

    def _min_interval(self) -> float:
        """Seconds between requests under the cap (0.0 when uncapped)."""
        cap = self.max_rps()
        return 1 / cap if cap else 0.0

    # ── in-scope allowlist ───────────────────────────────────────────────────
    @staticmethod
    def scope_restricted() -> bool:
        """True when SHADOWGRID_SCOPE limits which hosts may receive target traffic."""
        return bool(scope_allowlist())

    @staticmethod
    def _in_scope(url_or_host: str) -> bool:
        return host_in_scope(url_or_host)

    def _scoped(self, values: Iterable[str]) -> list[str]:
        """Drop hosts/URLs the allowlist does not admit (no-op without one)."""
        values = list(values)
        if not self.scope_restricted():
            return values
        kept = [v for v in values if host_in_scope(v)]
        if len(kept) != len(values):
            logger.info("[%s] scope allowlist dropped %d of %d target(s)",
                        self.name, len(values) - len(kept), len(values))
        return kept

    def _scope_redirect_args(self) -> list[str]:
        """nuclei: templates with ``redirects: true`` follow redirects to any host. Under an
        allowlist, -follow-host-redirects keeps same-host redirects and refuses off-host
        ones, even for such templates (verified against nuclei 3.11)."""
        return ["-follow-host-redirects"] if self.scope_restricted() else []

    def _crawl_scope_args(self) -> list[str]:
        """katana scope under an allowlist: crawl across every allowlisted host, never into
        an out-of-scope one; fall back to the start host only when the scope cannot be
        expressed as crawler regexes."""
        if not self.scope_restricted():
            return []
        regexes = crawl_scope_regexes(scope_allowlist(), getattr(self, "_oos", []))
        if regexes is None:
            return ["-fs", "fqdn"]
        allow, deny = regexes
        return ["-cs", allow] + (["-cos", deny] if deny else [])

    def _client_session(self, **kwargs: Any):
        """An aiohttp session for TARGET traffic: proxied when a proxy is set, paced
        to SHADOWGRID_MAX_RPS when a cap is set, and refusing out-of-scope hosts
        (including redirect targets) when SHADOWGRID_SCOPE is set."""
        from yarl import URL
        proxy = self.proxy_url()
        if proxy:
            kwargs.setdefault("proxy", proxy)
        traces: list = list(kwargs.get("trace_configs") or [])
        if self.scope_restricted():
            async def check_start(_session, _ctx, params) -> None:
                if not host_in_scope(str(params.url)):
                    raise OutOfScopeError(f"out of scope: {params.url.host}")

            async def check_redirect(_session, _ctx, params) -> None:
                location = params.response.headers.get("Location", "")
                target = params.response.url.join(URL(location)) if location else params.url
                if not host_in_scope(str(target)):
                    raise OutOfScopeError(f"redirect out of scope: {target.host}")

            guard = aiohttp.TraceConfig()
            guard.on_request_start.append(check_start)
            guard.on_request_redirect.append(check_redirect)
            traces.append(guard)
        interval = self._min_interval()
        if interval:
            lock = asyncio.Lock()
            state = {"next": 0.0}

            async def pace(_session, _ctx, _params) -> None:
                # Serialise request starts so they are at least `interval` apart,
                # however many coroutines the tool fans out.
                async with lock:
                    now = time.monotonic()
                    wait = state["next"] - now
                    if wait > 0:
                        await asyncio.sleep(wait)
                    state["next"] = max(now, state["next"]) + interval

            trace = aiohttp.TraceConfig()
            trace.on_request_start.append(pace)
            traces.append(trace)
        if traces:
            kwargs["trace_configs"] = traces
        return aiohttp.ClientSession(**kwargs)

    def _redact_sensitive_text(self, value: str) -> str:
        """Remove configured header values from persisted tool error messages."""
        redacted = value
        for header_value in (
            *getattr(self, "_request_headers", {}).values(),
            *getattr(self, "_credential_headers", {}).values(),
        ):
            if header_value:
                redacted = redacted.replace(header_value, "<redacted>")
        return redacted

    async def _run_proc(self, cmd: list[str], stdin_text: str | None, timeout: int) -> RunResult:
        """Shared subprocess runner with cancellation registration and partial-output
        capture on timeout. On timeout the process is terminated and any output it
        already buffered is still returned so callers can salvage partial results."""
        scan_id = getattr(self, "_scan_id", "")
        t0 = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *[str(c) for c in cmd],
                # Never inherit stdin: ProjectDiscovery tools (pd-httpx, katana, ...) read
                # extra targets from any non-TTY stdin even when -list is given, so under a
                # non-interactive caller holding an open pipe they block until the timeout.
                stdin=asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return RunResult("", f"Binary not found: {cmd[0]}", 127, 0)

        process_registry.register(scan_id, proc)
        stdin_bytes = stdin_text.encode() if stdin_text is not None else None
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes), timeout=timeout
            )
            return RunResult(stdout.decode(errors="replace"),
                             stderr.decode(errors="replace"),
                             proc.returncode or 0,
                             time.monotonic() - t0)
        except asyncio.TimeoutError:
            logger.warning(f"{self.name} timed out after {timeout}s — terminating, salvaging partial output")
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            # Give the process a brief window to flush buffered output, then read it.
            partial_out = b""
            try:
                partial_out, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            except Exception:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
            return RunResult(partial_out.decode(errors="replace"),
                             f"Timeout after {timeout}s", 1, timeout)
        finally:
            process_registry.unregister(scan_id, proc)

    async def _validate_urls(
        self,
        urls: list[str],
        out_dir: Path,
        tag: str,
        *,
        timeout: int = 900,
    ) -> list[str]:
        """Return only the URLs that still respond, dropping stale/dead links.

        Passive URL sources (waybackurls, gau, urlfinder) and crawlers accumulate
        historical links whose hosts or pages have since disappeared. We re-probe
        every discovered URL with ProjectDiscovery httpx and keep those that answer
        with a non-"gone" HTTP status (see ``URL_GONE_STATUS``). Hosts that no longer
        resolve or refuse the connection produce no output and are dropped.

        Safety: if no httpx binary is available, or the prober errors/returns nothing,
        the original list is returned unchanged so validation never silently wipes a
        dataset when the tooling is missing. The spawned prober is registered for
        cancellation because it runs through :meth:`_exec`.
        """
        unique = list(dict.fromkeys(u.strip() for u in urls if u and u.strip().startswith("http")))
        # Archive sources return URLs for every subdomain they ever saw; never probe —
        # or pass downstream — one the scope allowlist does not admit.
        unique = self._scoped(unique)
        if not unique:
            return []

        # Use the ProjectDiscovery binary staged as ``pd-httpx``. A bare ``httpx`` on
        # PATH is the unrelated Python HTTP client CLI in this project, so it is never
        # used as a fallback here.
        prober = shutil.which("pd-httpx")
        if prober is None:
            logger.info("[%s] pd-httpx not found — skipping URL validation, keeping %d URL(s)",
                        self.name, len(unique))
            return unique

        probe_in = out_dir / f"{tag}_validate_in.txt"
        probe_in.write_text("\n".join(unique) + "\n")

        try:
            command = [
                prober, "-silent", "-json", "-no-color",
                "-list", str(probe_in),
                "-timeout", "8", "-retries", "0", "-threads", "60",
            ] + self._header_args(hosts=self._hosts_in(unique)) + self._proxy_args("-http-proxy") \
              + self._pd_rate_args()
            result = await self._exec(command, timeout=timeout)
        except Exception:
            logger.exception("[%s] URL validation prober failed — keeping unvalidated URLs", self.name)
            return unique

        # Map each probed input URL to the status code it returned.
        responded: dict[str, int | None] = {}
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            target = obj.get("input") or obj.get("url")
            if not target:
                continue
            code = obj.get("status_code")
            if code is None:
                code = obj.get("status-code")
            responded[str(target).strip()] = code

        # A prober that returned nothing usable (crash, all timeouts) must not be
        # allowed to erase the whole dataset — keep the unvalidated URLs instead.
        if not responded:
            logger.warning("[%s] URL validation produced no output — keeping %d unvalidated URL(s)",
                           self.name, len(unique))
            return unique

        # Only when the prober finished normally can absence be read as "dead host".
        # On a timeout/crash (non-zero exit) httpx may not have reached every URL, so
        # un-probed URLs are kept rather than mistaken for dead ones.
        completed = result.returncode == 0
        valid = []
        for url in unique:
            code = responded.get(url)
            if code in URL_GONE_STATUS:
                continue                      # confirmed gone (404/410)
            if code is None and completed:
                continue                      # probe finished, host never answered → dead
            valid.append(url)

        logger.info("[%s] URL validation kept %d/%d URL(s)%s",
                    self.name, len(valid), len(unique), "" if completed else " (probe incomplete — kept unprobed)")
        return valid

    def _write(self, path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def _read_lines(self, path: Path) -> list[str]:
        if not path.exists():
            return []
        return [l.strip() for l in path.read_text(errors="replace").splitlines() if l.strip()]

    def _target_hosts(self, domain: str, out_dir: Path, limit: int = 500) -> list[str]:
        """Return the in-scope hosts that URL-discovery tools should query.

        Prefers the merged subdomain hand-off file (so URLs are gathered for every
        discovered subdomain, not only the apex) and always falls back to the root
        domain when no subdomains were enumerated.
        """
        hosts = {self._extract_host(h) for h in self._read_lines(out_dir / "subdomains_merged.txt")}
        root = self._extract_host(domain) or domain.strip().lower()
        hosts.add(root)
        scoped = sorted(
            h for h in hosts if h and (h == root or h.endswith("." + root))
        )
        return scoped[:limit] or [root]

    @staticmethod
    def _extract_host(value: str) -> str:
        value = (value or "").strip().lower().lstrip("*.")
        if not value:
            return ""
        if "://" in value:
            return (urlparse(value).hostname or "").strip(".")
        value = value.split("/", 1)[0].split("?", 1)[0]
        if value.count(":") == 1:
            value = value.rsplit(":", 1)[0]
        return value.strip(".")

    @classmethod
    def _is_oos(cls, value: str, oos: list[str]) -> bool:
        import fnmatch
        host = cls._extract_host(value)
        if not host:
            return False
        for raw in oos:
            pattern = (raw or "").strip().lower()
            clean = cls._extract_host(pattern)
            if not clean:
                continue
            if fnmatch.fnmatch(host, pattern):
                return True
            if pattern.startswith("*.") and host.endswith(pattern[1:]):
                return True
            if host == clean or host.endswith(f".{clean}"):
                return True
        return False

    @classmethod
    def _filter_oos(cls, data: list[dict], oos: list[str]) -> list[dict]:
        filtered = []
        for row in data:
            host = str(row.get("host") or row.get("domain") or row.get("url", ""))
            if not cls._is_oos(host, oos):
                filtered.append(row)
        return filtered
