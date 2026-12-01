"""Turn a URL, a raw HTTP request, a curl command, or a Burp XML export into
one or more RequestSpec objects REAPER can test."""

from __future__ import annotations

import base64
import re
import shlex
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from reaper import RequestSpec, from_url


class ParseError(ValueError):
    """The input could not be turned into a request."""


def parse_raw_request(text: str, scheme: str, source: str) -> RequestSpec:
    """Parse a raw HTTP request, such as Burp's 'Copy to file' / Repeater save."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        raise ParseError("empty request")
    request_line = lines[0].split()
    if len(request_line) < 2:
        raise ParseError(f"not a valid request line: {lines[0]!r}")
    method, path = request_line[0], request_line[1]

    headers: dict[str, str] = {}
    body_start = len(lines)
    for i, line in enumerate(lines[1:], 1):
        if not line.strip():
            body_start = i + 1
            break
        name, _, value = line.partition(":")
        if name and value:
            headers[name.strip()] = value.strip()
    body = "\n".join(lines[body_start:]) if body_start < len(lines) else None
    if body == "":
        body = None

    host = headers.get("Host")
    if not host:
        raise ParseError("the request has no Host header; cannot build a URL")
    url = path if path.startswith(("http://", "https://")) else f"{scheme}://{host}{path}"
    content_type = headers.get("Content-Type", "")
    is_form = bool(body) and "application/json" not in content_type.lower()
    parts = urlsplit(url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    query = parse_qsl(parts.query, keep_blank_values=True)
    return RequestSpec(method, base, query, headers, body, is_form, source=source)


_CURL_HEADER = re.compile(r"^-H$|^--header$")
_CURL_DATA = re.compile(r"^-d$|^--data$|^--data-raw$|^--data-binary$|^--data-urlencode$")


def parse_curl(command: str, source: str) -> RequestSpec:
    """Parse a 'curl ...' command line, such as Burp's 'Copy as curl command'."""
    try:
        tokens = shlex.split(command.strip())
    except ValueError as exc:
        raise ParseError(f"could not tokenize the curl command: {exc}") from exc
    if not tokens or tokens[0] != "curl":
        raise ParseError("not a curl command (must start with 'curl')")

    url = None
    method = None
    headers: dict[str, str] = {}
    body = None
    i = 1
    while i < len(tokens):
        token = tokens[i]
        if token in ("-X", "--request"):
            i += 1
            method = tokens[i]
        elif _CURL_HEADER.match(token):
            i += 1
            name, _, value = tokens[i].partition(":")
            headers[name.strip()] = value.strip()
        elif _CURL_DATA.match(token):
            i += 1
            body = tokens[i] if body is None else body + "&" + tokens[i]
        elif token in ("-b", "--cookie"):
            i += 1
            headers["Cookie"] = tokens[i]
        elif token in ("-A", "--user-agent"):
            i += 1
            headers["User-Agent"] = tokens[i]
        elif token in ("-G", "--compressed", "--http1.1", "--http2", "-k", "--insecure"):
            pass  # -k/--insecure is controlled by REAPER's own -k flag instead
        elif not token.startswith("-") and url is None:
            url = token
        i += 1
    if url is None:
        raise ParseError("no URL found in the curl command")
    if method is None:
        method = "POST" if body else "GET"
    spec = from_url(method, url, headers, body)
    spec.source = source
    return spec


def parse_burp_xml(path: Path) -> list[RequestSpec]:
    """Parse a Burp 'Save items' XML export (Proxy history or Target sitemap)."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ParseError(f"not a valid XML file: {exc}") from exc
    specs = []
    for index, item in enumerate(root.findall(".//item"), 1):
        request_el = item.find("request")
        url_el = item.find("url")
        if request_el is None or not request_el.text:
            continue
        is_b64 = request_el.get("base64", "false").lower() == "true"
        raw = base64.b64decode(request_el.text) if is_b64 else request_el.text.encode()
        text = raw.decode("utf-8", errors="replace")
        scheme = urlsplit(url_el.text).scheme if url_el is not None and url_el.text else "https"
        source = f"{path.name}#{index}" + (f" ({url_el.text})" if url_el is not None else "")
        try:
            specs.append(parse_raw_request(text, scheme, source))
        except ParseError:
            continue
    if not specs:
        raise ParseError("no usable <item><request> entries found in the XML export")
    return specs
