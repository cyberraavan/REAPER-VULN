"""REAPER // interactive vulnerability-testing console.

Covers the common interactive case: a URL (optionally crawled) tested for
SQLi/XSS, plus a direct upload-endpoint check. Raw-request, curl-command and
Burp-XML imports stay command-line only - there is no sane way to browse to
a file from inside a terminal console, so importing one is simpler as a
single command.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, DataTable, Footer, Input, Label, RichLog, Select, Static, TabbedContent, TabPane

from reaper import (
    MAX_CONSECUTIVE_ERRORS,
    Abort,
    Finding,
    Scanner,
    build_jobs,
    estimate_requests,
    from_url,
    make_client,
    test_upload,
)

MAIN = "#b388ff"
DIM = "#4a3a5c"
ACID = "#9fef00"
RED = "#ff2d55"
AMBER = "#ffb000"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

TAGLINES = [
    "every input is a question. most answer honestly.",
    "the form does not lie; the backend might.",
    "what the server trusts, REAPER asks twice.",
]

RATE_CHOICES = [("10 req/s (default)", 10), ("20 req/s (fast)", 20), ("50 req/s (max)", 50)]
SEVERITY_STYLE = {"high": f"bold {RED}", "medium": f"bold {AMBER}", "low": f"bold {ACID}", "info": DIM}


class _Args:
    """A tiny stand-in for argparse.Namespace, just enough for build_jobs()."""

    def __init__(self, sqli: bool, xss: bool, time_based: bool, delay: int) -> None:
        self.sqli = sqli
        self.xss = xss
        self.time_based = time_based
        self.delay = delay


class AuthGate(ModalScreen[bool]):
    BINDINGS = [Binding("escape", "deny", "Abort")]

    def __init__(self, target: str, checks: str, estimate: int, rate: float) -> None:
        super().__init__()
        self.target = target
        self.checks = checks
        self.estimate = estimate
        self.rate = rate

    def compose(self) -> ComposeResult:
        minutes = self.estimate / self.rate / 60
        with Vertical(id="gate"):
            yield Label("[ RULES OF ENGAGEMENT ]", id="gate-title")
            yield Static(
                Text.assemble(
                    ("target  ", DIM),
                    (self.target, f"bold {RED}"),
                    "\n\n",
                    (f"checks  {self.checks}\n", MAIN),
                    (
                        f"This sends roughly {self.estimate}+ requests, about {minutes:.1f} min at "
                        f"{self.rate:g} req/s. No exploit payloads, no live code is uploaded.\n\n",
                        MAIN,
                    ),
                    ("Confirm this host is inside an authorized engagement scope.", f"bold {AMBER}"),
                ),
                id="gate-body",
            )
            with Horizontal(id="gate-buttons"):
                yield Button("AUTHORIZED", id="gate-yes")
                yield Button("ABORT", id="gate-no")

    @on(Button.Pressed, "#gate-yes")
    def confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#gate-no")
    def action_deny(self) -> None:
        self.dismiss(False)


class Reaper(App):
    TITLE = "REAPER — SQLi/XSS/upload tester"
    CSS_PATH = "reaper.tcss"
    BINDINGS = [
        Binding("ctrl+s", "save_report", "Save report", priority=True),
        Binding("ctrl+l", "clear_log", "Clear log", priority=True),
        Binding("ctrl+q", "quit", "Quit", priority=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.authorized: set[str] = set()
        self.current_target: str | None = None
        self.findings: list[Finding] = []
        self.scan_active = False
        self.progress = ""
        self._spin = 0
        self._tagline = 0

    def compose(self) -> ComposeResult:
        with Horizontal(id="root"):
            with Vertical(id="sidebar"):
                yield Static(Text("REAPER", style=f"bold {MAIN}"), id="brand")
                yield Static(Text("vuln console", style=DIM), id="subbrand")
                yield Static(id="tagline")
                yield Static("─" * 40, id="rule", classes="rule")
                yield Label("TARGET URL", classes="field-label")
                yield Input(placeholder="https://target/page?id=1", id="target")
                yield Checkbox("SQL injection", value=True, id="sqli")
                yield Checkbox("Reflected XSS", value=True, id="xss")
                yield Checkbox("Time-based blind SQLi (slow)", value=False, id="time-based")
                yield Checkbox("Crawl the site (spider links/forms)", value=False, id="crawl")
                yield Label("UPLOAD ENDPOINT  (optional)", classes="field-label")
                yield Input(placeholder="https://target/upload", id="upload-url")
                yield Label("RATE", classes="field-label")
                yield Select(RATE_CHOICES, value=10, allow_blank=False, id="rate")
                yield Button("EXECUTE", id="execute")
                yield Static(id="sidebar-status")
            with Vertical(id="main"):
                with TabbedContent(id="views"):
                    with TabPane("FINDINGS", id="tab-findings"):
                        yield DataTable(id="results", cursor_type="row")
                    with TabPane("LOG", id="tab-log"):
                        yield RichLog(id="opslog", wrap=True)
                yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#results", DataTable).add_columns("SEVERITY", "KIND", "PARAM", "DETAIL", "URL")
        self.query_one("#target", Input).focus()
        self.set_interval(0.1, self.render_status)
        self.set_interval(7.0, self._next_tagline)
        self._next_tagline()
        self.log_line("[*] booting REAPER v0.1 ... made by CyberRaavan", DIM)
        self.log_line("[!] detection-only: no exfiltration, no script execution, no live uploads", AMBER)
        self.log_line("[>] fill in the sidebar and hit EXECUTE", MAIN)

    def _next_tagline(self) -> None:
        self._tagline = (self._tagline + 1) % len(TAGLINES)
        self.query_one("#tagline", Static).update(Text(TAGLINES[self._tagline], style=f"italic {DIM}"))

    def log_line(self, message: str, style: str = MAIN) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.query_one("#opslog", RichLog).write(Text.assemble((f"[{stamp}] ", DIM), (message, style)))

    def render_status(self) -> None:
        self._spin = (self._spin + 1) % len(SPINNER)
        line = Text()
        line.append(" TARGET ", style=f"bold #000000 on {RED}")
        line.append(f" {self.current_target or '--'} ", style=f"bold {MAIN}")
        line.append("│ ", style=DIM)
        if self.scan_active:
            line.append(f"{SPINNER[self._spin]} TESTING  ", style=f"bold {AMBER}")
        else:
            line.append("· IDLE  ", style=DIM)
        if self.progress:
            line.append(self.progress, style=DIM)
        status = self.query("#status")
        if status:
            status.first(Static).update(line)
        side = self.query("#sidebar-status")
        if side:
            tag = Text("TESTING", style=f"bold {AMBER}") if self.scan_active else Text("IDLE", style=DIM)
            side.first(Static).update(tag)

    @on(Input.Submitted, "#target")
    @on(Button.Pressed, "#execute")
    def request_scan(self, event) -> None:
        raw = self.query_one("#target", Input).value.strip()
        upload_url = self.query_one("#upload-url", Input).value.strip()
        sqli = self.query_one("#sqli", Checkbox).value
        xss = self.query_one("#xss", Checkbox).value
        time_based = self.query_one("#time-based", Checkbox).value
        crawl = self.query_one("#crawl", Checkbox).value
        rate = self.query_one("#rate", Select).value

        if not raw and not upload_url:
            self.log_line("[!] give a target URL and/or an upload endpoint", f"bold {RED}")
            return
        if raw:
            parts = urlsplit(raw)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                self.log_line("[!] target must be a full http(s):// URL", f"bold {RED}")
                return
        if upload_url:
            up = urlsplit(upload_url)
            if up.scheme not in ("http", "https") or not up.hostname:
                self.log_line("[!] upload endpoint must be a full http(s):// URL", f"bold {RED}")
                return
        if not (sqli or xss) and not upload_url:
            self.log_line("[!] pick at least one check, or give an upload endpoint", f"bold {RED}")
            return

        args = _Args(sqli, xss, time_based, 5)
        hosts = set()
        if raw:
            hosts.add(urlsplit(raw).hostname.lower())
        if upload_url:
            hosts.add(urlsplit(upload_url).hostname.lower())
        target_desc = raw or upload_url
        checks = ", ".join(n for n, on_ in (("SQLi", sqli), ("XSS", xss)) if on_)
        if upload_url:
            checks = (checks + ", " if checks else "") + "file upload"
        if crawl and raw:
            checks += " (crawling)"
        estimate = estimate_requests(1, sqli, xss, time_based, 1 if upload_url else 0) or 20

        def go() -> None:
            self.start_scan(target_desc, raw, upload_url, args, crawl, rate, hosts)

        new_hosts = hosts - self.authorized
        if not new_hosts:
            go()
            return

        def on_gate(confirmed: bool | None) -> None:
            if confirmed:
                self.authorized |= hosts
                self.log_line(f"[+] scope confirmed for {', '.join(hosts)}", MAIN)
                go()
            else:
                self.log_line("[-] aborted: target not confirmed in scope", AMBER)

        self.push_screen(AuthGate(target_desc, checks, estimate, rate), on_gate)

    def start_scan(self, target: str, url: str, upload_url: str, args: _Args, crawl: bool, rate: float, hosts: set) -> None:
        self.current_target = target
        self.findings = []
        self.progress = ""
        self.query_one("#results", DataTable).clear()
        self.run_scan(url, upload_url, args, crawl, rate, hosts)

    @work(exclusive=True, group="scan")
    async def run_scan(self, url: str, upload_url: str, args: _Args, crawl: bool, rate: float, hosts: set) -> None:
        self.scan_active = True
        started = time.monotonic()
        self.log_line(f"[*] target acquired: {self.current_target}", f"bold {RED}")

        def report(finding: Finding) -> None:
            self.findings.append(finding)
            self.add_finding(finding)

        async with make_client(10.0, insecure=False) as client:
            scanner = Scanner(client, rate, hosts)
            scanner.max_errors = MAX_CONSECUTIVE_ERRORS
            specs = [from_url("GET", url, {}, None)] if url and not crawl else []
            try:
                if url and crawl:
                    from crawler import crawl as do_crawl

                    self.log_line(f"[*] crawling {url}", MAIN)
                    crawled_specs, crawled_uploads = await do_crawl(client, url, depth=2, max_pages=40)
                    specs = crawled_specs
                    self.log_line(f"[*] found {len(specs)} testable request(s)", MAIN)
                    for u in crawled_uploads:
                        for finding in await test_upload(scanner, u["url"], u["field"], u.get("fields", {})):
                            report(finding)
                jobs = build_jobs(specs, args, scanner, report)
                if upload_url:
                    for finding in await test_upload(scanner, upload_url, "file", {}):
                        report(finding)
                for i, job in enumerate(jobs, 1):
                    self.progress = f"{i}/{len(jobs)} test(s)"
                    await job()
            except Abort as exc:
                self.log_line(f"[x] {exc}", f"bold {RED}")
                self.scan_active = False
                self.progress = ""
                return
        self.scan_active = False
        self.progress = ""
        elapsed = time.monotonic() - started
        self.log_line(
            f"[*] sweep complete in {elapsed:.1f}s, {len(self.findings)} finding(s). ctrl+s saves the report",
            f"bold {MAIN}",
        )

    def add_finding(self, finding: Finding) -> None:
        style = SEVERITY_STYLE.get(finding.severity, MAIN)
        self.query_one("#results", DataTable).add_row(
            Text(finding.severity.upper(), style=style), finding.kind, finding.param, finding.detail, finding.url
        )
        self.log_line(f"[+] [{finding.severity.upper()}] {finding.kind} {finding.param}: {finding.detail}", style)

    def action_save_report(self) -> None:
        if not self.current_target or not self.findings:
            self.log_line("[!] nothing to save yet, run a scan first", AMBER)
            return
        host = urlsplit(self.current_target).hostname or "target"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_dir = Path("reports")
        out_dir.mkdir(exist_ok=True)
        path = out_dir / f"{host}_{stamp}.json"
        payload = {
            "tool": "REAPER",
            "author": "CyberRaavan",
            "target": self.current_target,
            "finished": datetime.now(timezone.utc).isoformat(),
            "findings": [asdict(f) for f in self.findings],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.log_line(f"[+] report saved: {path}", f"bold {MAIN}")

    def action_clear_log(self) -> None:
        self.query_one("#opslog", RichLog).clear()


def run_ui() -> int:
    Reaper().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_ui())
