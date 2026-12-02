#!/usr/bin/env python3
"""REAPER: SQL injection, reflected XSS, and file-upload testing for authorized
security testing.

REAPER sends safe, detection-only probes. It does not exfiltrate data via
SQLi, does not execute JavaScript, and does not upload or run live exploit
code - it flags permissive behaviour for you to verify by hand.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import html
import json
import os
import re
import secrets
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

USER_AGENT = "REAPER/0.1 (authorized security testing)"
BODY_LIMIT = 1024 * 1024
INJECT_KEYWORD = "INJECT"
DEFAULT_TIMEOUT = 10.0
DEFAULT_RATE = 10.0
DEFAULT_DELAY = 5
MAX_CONSECUTIVE_ERRORS = 20


class Abort(Exception):
    """The run cannot usefully continue."""


# ------------------------------------------------------------- request model


@dataclass(frozen=True)
class Param:
    name: str
    value: str
    location: str  # "query" | "body"


@dataclass
class RequestSpec:
    """One request to test, with its injectable parameters already identified."""

    method: str
    url: str  # scheme://host/path, no query string
    query: list[tuple[str, str]]
    headers: dict[str, str]
    body: str | None
    body_is_form: bool
    source: str
    params: list[Param] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.params:
            return
        # An explicit placeholder anywhere (url, a header value, or the body)
        # takes priority over auto-detection - the only way to target a
        # header, a JSON field, or one specific spot in a path.
        haystack = self.url + "".join(self.headers.values()) + (self.body or "")
        if INJECT_KEYWORD in haystack:
            self.params = [Param(INJECT_KEYWORD, INJECT_KEYWORD, "keyword")]
            return
        self.params = [Param(k, v, "query") for k, v in self.query]
        if self.body_is_form and self.body:
            self.params += [Param(k, v, "body") for k, v in parse_qsl(self.body, keep_blank_values=True)]

    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()

    def render(self, param: Param, value: str) -> tuple[str, dict[str, str], str | None]:
        """Return (url, headers, body) with `param` replaced by `value`."""
        if param.location == "keyword":
            return self.render_keyword(INJECT_KEYWORD, value)
        if param.location == "query":
            query = [(k, value if (k, v) == (param.name, param.value) else v) for k, v in self.query]
            url = f"{self.url}?{urlencode(query)}" if query else self.url
            return url, self.headers, self.body
        url = f"{self.url}?{urlencode(self.query)}" if self.query else self.url
        pairs = parse_qsl(self.body or "", keep_blank_values=True)
        pairs = [(k, value if (k, v) == (param.name, param.value) else v) for k, v in pairs]
        return url, self.headers, urlencode(pairs)

    def render_keyword(self, keyword: str, value: str) -> tuple[str, dict[str, str], str | None]:
        """Substitute a literal placeholder anywhere in the url, headers or body."""
        query = [(k, v.replace(keyword, value)) for k, v in self.query]
        url = f"{self.url.replace(keyword, value)}?{urlencode(query)}" if query else self.url.replace(keyword, value)
        headers = {k: v.replace(keyword, value) for k, v in self.headers.items()}
        body = self.body.replace(keyword, value) if self.body else self.body
        return url, headers, body


def from_url(method: str, url: str, headers: dict[str, str], body: str | None) -> RequestSpec:
    parts = urlsplit(url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    query = parse_qsl(parts.query, keep_blank_values=True)
    is_form = bool(body) and "application/json" not in headers.get("Content-Type", "").lower()
    return RequestSpec(method, base, query, headers, body, is_form, source=url)


# --------------------------------------------------------------- HTTP layer


class ScopeViolation(httpx.HTTPError):
    """A request attempted to leave the explicitly authorized host(s)."""


def make_client(timeout: float, insecure: bool, proxy: str | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
        follow_redirects=False,
        verify=not insecure,
        proxy=proxy,
    )


HUB_URL = os.environ.get("COVEN_HUB_URL")
HUB_TOKEN = os.environ.get("COVEN_HUB_TOKEN")
# Set only by COVEN when this run is one step of a chain. COVEN calls REAPER
# once per WRAITH-found URL (each with its own ?id=1 probe appended), so
# target below is that one probe URL, not the chain's overall target -
# without this, every hub push from a chained run would be tagged with
# whichever single URL REAPER happened to be testing, and COVEN's live view
# (which filters by the chain's exact target) would never see it.
HUB_TARGET = os.environ.get("COVEN_HUB_TARGET")


async def _push_hub(client: httpx.AsyncClient, path: str, payload: dict) -> None:
    """Optionally mirror a finding to COVEN's local hub, in real time, in
    addition to the normal -o file this tool already writes. A complete
    no-op unless COVEN itself set COVEN_HUB_URL/COVEN_HUB_TOKEN for this
    process; REAPER works exactly as before when run on its own. The hub
    being slow, offline, or gone mid-scan must never fail or stall the scan
    itself, so failures here are swallowed.
    """
    if not HUB_URL:
        return
    with contextlib.suppress(httpx.HTTPError, asyncio.TimeoutError):
        await client.post(
            f"{HUB_URL}{path}", json=payload, headers={"Authorization": f"Bearer {HUB_TOKEN}"}, timeout=2.0
        )


class Scanner:
    """Rate-limited, scope-checked request sender with timing capture."""

    def __init__(self, client: httpx.AsyncClient, rate: float, allowed_hosts: set[str]) -> None:
        self.client = client
        self.interval = 1 / rate
        self.allowed_hosts = allowed_hosts
        self.next_slot = 0.0
        self.errors = 0
        self.consecutive_errors = 0
        self.max_errors = MAX_CONSECUTIVE_ERRORS

    async def _throttle(self) -> None:
        now = asyncio.get_running_loop().time()
        slot = max(now, self.next_slot)
        self.next_slot = slot + self.interval
        await asyncio.sleep(slot - now)

    async def send(
        self, method: str, url: str, headers: dict[str, str], body: str | None, extra_timeout: float = 0.0
    ) -> tuple[httpx.Response, bytes, float] | None:
        host = (urlsplit(url).hostname or "").lower()
        if host not in self.allowed_hosts:
            raise ScopeViolation(f"blocked out-of-scope request to {url}")
        await self._throttle()
        started = time.monotonic()
        try:
            timeout = httpx.Timeout(self.client.timeout.read + extra_timeout) if extra_timeout else None
            response = await self.client.request(method, url, headers=headers, content=body, timeout=timeout)
            body_bytes = response.content[:BODY_LIMIT]
        except httpx.HTTPError:
            self.errors += 1
            self.consecutive_errors += 1
            if self.consecutive_errors >= self.max_errors:
                raise Abort(f"{self.max_errors} requests failed in a row, is the target up?") from None
            return None
        self.consecutive_errors = 0
        return response, body_bytes, time.monotonic() - started

    async def send_multipart(
        self, method: str, url: str, data: dict[str, str], files: dict
    ) -> tuple[httpx.Response, bytes] | None:
        host = (urlsplit(url).hostname or "").lower()
        if host not in self.allowed_hosts:
            raise ScopeViolation(f"blocked out-of-scope request to {url}")
        await self._throttle()
        try:
            response = await self.client.request(method, url, data=data, files=files)
            return response, response.content[:BODY_LIMIT]
        except httpx.HTTPError:
            self.errors += 1
            self.consecutive_errors += 1
            if self.consecutive_errors >= self.max_errors:
                raise Abort(f"{self.max_errors} requests failed in a row, is the target up?") from None
            return None


# -------------------------------------------------------------------- SQLi

QUOTE_BREAK_PAYLOADS = ["'", '"', "\\", "''", "' OR '", '" OR "']

SQL_ERROR_SIGNATURES = [
    r"sql syntax.*mysql",
    r"warning.*\Wmysqli?_",
    r"valid mysql result",
    r"mysqlclient\.",
    r"com\.mysql\.jdbc",
    r"check the manual that corresponds to your (mariadb|mysql) server version",
    r"ora-\d{5}",
    r"oracle error",
    r"oracle.*driver",
    r"microsoft ole db provider for odbc drivers",
    r"unclosed quotation mark after the character string",
    r"microsoft sql native client error",
    r"sqlserver jdbc driver",
    r"postgresql.*error",
    r"org\.postgresql\.util\.psqlexception",
    r"warning.*\Wpg_",
    r"valid postgresql result",
    r"npgsql\.",
    r"sqlite\.exception",
    r"system\.data\.sqlite\.sqliteexception",
    r"sqlite3::query",
    r"unrecognized token:",
    r'near ".*": syntax error',
    r"you have an error in your sql syntax",
    r"\[sqlstate",
]
_SQL_ERROR_RE = re.compile("|".join(SQL_ERROR_SIGNATURES), re.I)

BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
    ('" AND "1"="1', '" AND "1"="2'),
]

TIME_PAYLOADS = [
    "' AND SLEEP({d})-- -",
    "' AND SLEEP({d})#",
    "'; WAITFOR DELAY '0:0:{d}'--",
    "' AND pg_sleep({d})-- -",
    ") AND SLEEP({d})-- -",
]


def _shape(body: bytes) -> tuple[int, int]:
    text = body.decode("utf-8", errors="replace")
    return len(body), len(text.split())


@dataclass(frozen=True)
class Finding:
    kind: str  # "sqli-error" | "sqli-boolean" | "sqli-time" | "xss" | "upload"
    severity: str  # "high" | "medium" | "low" | "info"
    source: str
    param: str
    detail: str
    url: str


async def test_sqli_param(scanner: Scanner, spec: RequestSpec, param: Param, time_based: bool, delay: int):
    """Error-based, boolean-based, and (optionally) time-based blind SQLi for one parameter."""
    findings: list[Finding] = []

    # Error-based: any quote/backslash that breaks the query should surface a DB error.
    for payload in QUOTE_BREAK_PAYLOADS:
        url, headers, body = spec.render(param, param.value + payload)
        result = await scanner.send(spec.method, url, headers, body)
        if not result:
            continue
        response, raw, _ = result
        if _SQL_ERROR_RE.search(raw.decode("utf-8", errors="replace")):
            findings.append(
                Finding(
                    "sqli-error", "high", spec.source, param.name,
                    f"payload {payload!r} produced a database error message", url,
                )
            )
            break  # one confirmed error-based hit is enough for this parameter

    # Boolean-based blind: a true and a false condition should differ, consistently.
    baseline_url, baseline_headers, baseline_body = spec.render(param, param.value)
    baseline = await scanner.send(spec.method, baseline_url, baseline_headers, baseline_body)
    if baseline:
        base_status, base_shape = baseline[0].status_code, _shape(baseline[1])
        for true_suffix, false_suffix in BOOLEAN_PAIRS:
            t_url, t_headers, t_body = spec.render(param, param.value + true_suffix)
            f_url, f_headers, f_body = spec.render(param, param.value + false_suffix)
            true_result = await scanner.send(spec.method, t_url, t_headers, t_body)
            false_result = await scanner.send(spec.method, f_url, f_headers, f_body)
            if not (true_result and false_result):
                continue
            true_shape, false_shape = _shape(true_result[1]), _shape(false_result[1])
            true_matches_base = true_result[0].status_code == base_status and true_shape == base_shape
            false_differs = false_result[0].status_code != base_status or false_shape != base_shape
            if true_matches_base and false_differs:
                findings.append(
                    Finding(
                        "sqli-boolean", "high", spec.source, param.name,
                        f"'{true_suffix.strip()}' matches the baseline, '{false_suffix.strip()}' does not", t_url,
                    )
                )
                break

    # Time-based blind: opt-in, since each attempt costs real seconds of target time.
    if time_based:
        control = await scanner.send(spec.method, baseline_url, baseline_headers, baseline_body)
        control_time = control[2] if control else 0.0
        for template in TIME_PAYLOADS:
            payload = template.format(d=delay)
            url, headers, body = spec.render(param, param.value + payload)
            confirmations = 0
            for _ in range(2):  # require the delay to reproduce once, to cut down false positives
                result = await scanner.send(spec.method, url, headers, body, extra_timeout=delay + 5)
                if result and result[2] - control_time >= delay * 0.8:
                    confirmations += 1
                else:
                    break
            if confirmations == 2:
                findings.append(
                    Finding(
                        "sqli-time", "high", spec.source, param.name,
                        f"payload {payload!r} reproducibly added ~{delay}s to the response time", url,
                    )
                )
                break
    return findings


# --------------------------------------------------------------------- XSS


def _xss_marker() -> str:
    return f"\"'><reaper{secrets.token_hex(4)}>"


async def test_xss_param(scanner: Scanner, spec: RequestSpec, param: Param) -> list[Finding]:
    marker = _xss_marker()
    url, headers, body = spec.render(param, marker)
    result = await scanner.send(spec.method, url, headers, body)
    if not result:
        return []
    text = result[1].decode("utf-8", errors="replace")
    if marker in text:
        return [
            Finding(
                "xss", "high", spec.source, param.name,
                "the exact payload, including unescaped quotes and angle brackets, is reflected verbatim", url,
            )
        ]
    escaped_variants = {
        html.escape(marker, quote=True),
        marker.replace("&", "&amp;").replace('"', "&quot;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;"),
    }
    if any(variant in text for variant in escaped_variants):
        return [
            Finding(
                "xss", "info", spec.source, param.name,
                "the payload is reflected but HTML-escaped; not exploitable through this vector", url,
            )
        ]
    return []


# -------------------------------------------------------------- file upload

UPLOAD_EXTENSIONS = [
    ("probe.php", "image/jpeg", "high"),
    ("probe.phtml", "image/jpeg", "high"),
    ("probe.php5", "image/jpeg", "high"),
    ("probe.pht", "image/jpeg", "high"),
    ("probe.asp", "image/jpeg", "high"),
    ("probe.aspx", "image/jpeg", "high"),
    ("probe.jsp", "image/jpeg", "high"),
    ("probe.svg", "image/svg+xml", "medium"),
    ("probe.jpg.php", "image/jpeg", "high"),
    ("probe.php;.jpg", "image/jpeg", "medium"),
    ("probe.jpg", "image/jpeg", "info"),  # control: a file that should always be accepted
]

_PATH_HINT = re.compile(r"""["'=]\s*((?:https?://[^"'\s]+|/[^"'\s<>]*?probe[^"'\s<>]*))["'\s<]""", re.I)


async def test_upload(
    scanner: Scanner, url: str, field: str, extra_fields: dict[str, str], method: str = "POST"
) -> list[Finding]:
    findings: list[Finding] = []
    origin = urlsplit(url)
    for filename, content_type, severity in UPLOAD_EXTENSIONS:
        nonce = secrets.token_hex(6)
        content = f"REAPER-UPLOAD-PROBE-{nonce}\n".encode()
        files = {field: (filename, content, content_type)}
        result = await scanner.send_multipart(method, url, extra_fields, files)
        if not result:
            continue
        response, body = result
        if response.status_code >= 400:
            continue
        text = body.decode("utf-8", errors="replace")
        accepted_detail = f"server accepted a {filename!r} upload (HTTP {response.status_code})"
        match = _PATH_HINT.search(text)
        if match:
            candidate = match.group(1)
            fetch_url = candidate if candidate.startswith("http") else f"{origin.scheme}://{origin.netloc}{candidate}"
            fetched = await scanner.send("GET", fetch_url, {}, None)
            if fetched and fetched[0].status_code == 200 and nonce in fetched[1].decode("utf-8", errors="replace"):
                findings.append(
                    Finding(
                        "upload", severity, url, filename,
                        f"{accepted_detail} and it is publicly reachable at {fetch_url} - verify manually whether "
                        "the server would execute it",
                        fetch_url,
                    )
                )
                continue
        if severity != "info":
            findings.append(Finding("upload", "low", url, filename, accepted_detail + "; storage location unknown", url))
    return findings


# --------------------------------------------------------------------- jobs


def estimate_requests(num_params: int, sqli: bool, xss: bool, time_based: bool, num_uploads: int) -> int:
    per_param = 0
    if sqli:
        per_param += len(QUOTE_BREAK_PAYLOADS) + 1 + len(BOOLEAN_PAIRS) * 2
        if time_based:
            per_param += 1 + len(TIME_PAYLOADS) * 2
    if xss:
        per_param += 1
    return per_param * num_params + num_uploads * len(UPLOAD_EXTENSIONS) * 2


def build_jobs(specs: list[RequestSpec], args: argparse.Namespace, scanner: Scanner, report) -> list:
    jobs = []
    for spec in specs:
        for param in spec.params:
            if args.sqli:

                async def sqli_job(spec=spec, param=param) -> None:
                    for finding in await test_sqli_param(scanner, spec, param, args.time_based, args.delay):
                        report(finding)

                jobs.append(sqli_job)
            if args.xss:

                async def xss_job(spec=spec, param=param) -> None:
                    for finding in await test_xss_param(scanner, spec, param):
                        report(finding)

                jobs.append(xss_job)
    return jobs


async def run_worker_pool(jobs: list, workers: int) -> None:
    from collections import deque

    queue = deque(jobs)

    async def worker() -> None:
        while queue:
            job = queue.popleft()
            await job()

    tasks = [asyncio.create_task(worker()) for _ in range(max(1, min(workers, len(jobs))))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()


# --------------------------------------------------------------------- CLI


def positive(kind):
    def convert(value: str):
        number = kind(value)
        if not number > 0:
            raise argparse.ArgumentTypeError("must be greater than 0")
        return number

    return convert


def parse_headers(raw: list[str]) -> dict[str, str]:
    headers = {}
    for item in raw:
        name, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"'{item}' is not a 'Name: value' header")
        headers[name.strip()] = value.strip()
    return headers


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="reaper", description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-u", "--url", help="a single URL to test, e.g. 'https://target/page?id=1'")
    source.add_argument("--request", type=Path, help="a raw HTTP request file (Burp 'Copy to file' / Repeater save)")
    source.add_argument("--curl", help="a 'curl ...' command, or a file containing one (Burp 'Copy as curl command')")
    source.add_argument("--burp-xml", type=Path, help="a Burp 'Save items' XML export (Proxy history or sitemap)")
    parser.add_argument("--scheme", default="https", choices=("http", "https"), help="for --request (default https)")
    parser.add_argument("--crawl", action="store_true", help="with -u, spider the site instead of testing one page")
    parser.add_argument("--depth", type=int, default=2, help="crawl depth (default 2)")
    parser.add_argument("--max-pages", type=positive(int), default=40, help="crawl page limit (default 40)")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method for -u (default GET)")
    parser.add_argument("-H", "--header", action="append", default=[], help="'Name: value', repeatable, for -u")
    parser.add_argument("-d", "--data", help="request body for -u (implies POST unless -X is given)")
    parser.add_argument("--sqli", action="store_true", help="test for SQL injection")
    parser.add_argument("--xss", action="store_true", help="test for reflected XSS")
    parser.add_argument("--upload-url", help="a file-upload endpoint to test directly")
    parser.add_argument("--upload-field", default="file", help="the file field name for --upload-url (default 'file')")
    parser.add_argument("--time-based", action="store_true", help="also try time-based blind SQLi (slow, heavier)")
    parser.add_argument("--delay", type=positive(int), default=DEFAULT_DELAY, help=f"seconds for --time-based (default {DEFAULT_DELAY})")
    parser.add_argument("-c", "--concurrency", type=positive(int), default=10, help="parallel workers (default 10)")
    parser.add_argument("-r", "--rate", type=positive(float), default=DEFAULT_RATE, help=f"max requests/s (default {DEFAULT_RATE:g})")
    parser.add_argument("-t", "--timeout", type=positive(float), default=DEFAULT_TIMEOUT, help="seconds per request")
    parser.add_argument("-o", "--output", type=Path, help="save results as JSON")
    parser.add_argument("-k", "--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--authorized", action="store_true", help="confirm you may test this target, skips the prompt")
    parser.add_argument(
        "--proxy",
        help="proxy URL, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:9050 (for Tor, run it and point "
        "here; see github.com/cyberraavan/SHROUD to keep its circuit rotating)",
    )
    args = parser.parse_args(argv)

    if not has_target(args):
        return args
    if (args.url or args.request or args.curl or args.burp_xml) and not (args.sqli or args.xss):
        args.sqli = args.xss = True  # a request source was given but no check was picked: run the default checks
    try:
        parse_headers(args.header)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def has_target(args: argparse.Namespace) -> bool:
    return bool(args.url or args.request or args.curl or args.burp_xml or args.upload_url)


def load_specs(args: argparse.Namespace) -> tuple[list[RequestSpec], list[dict]]:
    """Return (specs to test, upload jobs to run) from whichever source was given."""
    from parsers import parse_burp_xml, parse_curl, parse_raw_request

    if args.burp_xml:
        return parse_burp_xml(args.burp_xml), []
    if args.request:
        text = args.request.read_text(encoding="utf-8", errors="replace")
        return [parse_raw_request(text, args.scheme, str(args.request))], []
    if args.curl:
        text = Path(args.curl).read_text(encoding="utf-8") if Path(args.curl).is_file() else args.curl
        return [parse_curl(text, args.curl if len(args.curl) < 60 else "curl command")], []
    if args.url:
        headers = parse_headers(args.header)
        method = args.method if args.method != "GET" or not args.data else "POST"
        if args.crawl:
            return [], []  # filled in by run(), which needs an httpx client for crawling
        return [from_url(method, args.url, headers, args.data)], []
    if args.upload_url:
        return [], []  # nothing to parse; run() adds --upload-url as its own job
    raise Abort("no target given")


async def run(args: argparse.Namespace, specs: list[RequestSpec], uploads: list[dict], findings: list[Finding]) -> Scanner:
    target = args.url or str(args.request or args.curl or args.burp_xml or "")
    hub_pushes: list[asyncio.Task] = []

    def report(finding: Finding) -> None:
        findings.append(finding)
        print(
            f"[{finding.severity.upper():<6}] {finding.kind:<12} {finding.param:<20} {finding.detail}  ({finding.url})",
            flush=True,
        )
        if HUB_URL:
            payload = {
                "target": HUB_TARGET or target,
                "tool": "reaper",
                "kind": finding.kind,
                "severity": finding.severity,
                "detail": finding.detail,
                "url": finding.url,
            }
            # Fire-and-forget would risk the process exiting before the
            # request is sent; track it so we can wait for it below instead.
            hub_pushes.append(asyncio.create_task(_push_hub(client, "/api/findings", payload)))

    hosts = {spec.host() for spec in specs}
    if args.upload_url:
        hosts.add((urlsplit(args.upload_url).hostname or "").lower())
    hosts |= {(urlsplit(u["url"]).hostname or "").lower() for u in uploads}
    if args.crawl and args.url:
        # load_specs() returns nothing for crawl mode; the crawler (same host
        # only, by construction) fills specs/uploads in once it has a client.
        hosts.add((urlsplit(args.url).hostname or "").lower())

    async with make_client(args.timeout, args.insecure, args.proxy) as client:
        scanner = Scanner(client, args.rate, hosts)

        if args.crawl:
            from crawler import crawl

            print(f"[*] crawling {args.url} (depth {args.depth}, up to {args.max_pages} pages)", file=sys.stderr)
            crawled_specs, crawled_uploads = await crawl(client, args.url, args.depth, args.max_pages)
            specs = specs + crawled_specs
            uploads = uploads + crawled_uploads
            print(f"[*] found {len(specs)} testable request(s), {len(uploads)} upload form(s)", file=sys.stderr)

        jobs = build_jobs(specs, args, scanner, report)
        if args.upload_url:
            uploads = uploads + [{"url": args.upload_url, "field": args.upload_field, "fields": {}}]
        for upload in uploads:

            async def upload_job(upload=upload) -> None:
                for finding in await test_upload(scanner, upload["url"], upload["field"], upload.get("fields", {})):
                    report(finding)

            jobs.append(upload_job)

        print(f"[*] running {len(jobs)} test job(s) across {args.concurrency} workers", file=sys.stderr)
        await run_worker_pool(jobs, args.concurrency)
        if hub_pushes:
            await asyncio.gather(*hub_pushes)
    return scanner


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not has_target(args):
        from ui import run_ui  # imports textual only when the console is actually used

        return run_ui()

    try:
        specs, uploads = load_specs(args)
    except (OSError, ValueError, Abort) as exc:
        print(f"[!] cannot read target: {exc}", file=sys.stderr)
        return 2

    if not specs and not uploads and not args.crawl and not args.upload_url:
        print("[!] nothing to test: no parameters found. Use --upload-url for a bare upload form.", file=sys.stderr)
        return 2

    if not args.authorized:
        total_params = sum(len(s.params) for s in specs)
        num_uploads = len(uploads) + (1 if args.upload_url else 0)
        estimate = estimate_requests(total_params, args.sqli, args.xss, args.time_based, num_uploads)
        target_desc = args.url or args.request or args.curl or args.burp_xml
        checks = ", ".join(n for n, on in (("SQLi", args.sqli), ("XSS", args.xss)) if on)
        if num_uploads:
            checks = (checks + ", " if checks else "") + f"{num_uploads} upload endpoint(s)"
        print(f"Target: {target_desc}{' (crawling)' if args.crawl else ''}")
        print(f"Checks: {checks}")
        print(f"This sends roughly {estimate}+ requests at up to {args.rate:g} req/s.")
        if args.time_based:
            print(f"Time-based SQLi is on: each candidate costs up to {2 * args.delay}s of target response time.")
        try:
            answer = input("Type 'yes' if you are authorized to test it: ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() != "yes":
            print("[-] aborted", file=sys.stderr)
            return 1

    findings: list[Finding] = []
    code = 0
    try:
        scanner = asyncio.run(run(args, specs, uploads, findings))
        print(f"[*] done: {len(findings)} finding(s), {scanner.errors} request errors", file=sys.stderr)
    except Abort as exc:
        print(f"[x] {exc}", file=sys.stderr)
        code = 2
    except KeyboardInterrupt:
        print("\n[-] interrupted", file=sys.stderr)
        code = 130
    finally:
        if args.output:
            report = {
                "target": args.url or str(args.request or args.curl or args.burp_xml or ""),
                "findings": [asdict(f) for f in findings],
            }
            args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[*] saved {args.output}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
