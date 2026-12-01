"""A small same-host spider: follows links and reads forms to build the list
of RequestSpecs for 'live web app' testing. No JavaScript is executed."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from reaper import RequestSpec, from_url

STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf")


async def crawl(
    client: httpx.AsyncClient, start_url: str, depth: int, max_pages: int
) -> tuple[list[RequestSpec], list[dict]]:
    """Return (specs to test, upload forms found) by spidering same-host pages."""
    host = (urlsplit(start_url).hostname or "").lower()
    seen_pages: set[str] = {start_url}
    queue: list[tuple[str, int]] = [(start_url, 0)]
    specs: list[RequestSpec] = []
    seen_specs: set[tuple] = set()
    uploads: list[dict] = []

    def add_spec(method: str, url: str, headers: dict, body: str | None) -> None:
        spec = from_url(method, url, headers, body)
        if not spec.params:
            return
        key = (spec.method, spec.url, tuple(sorted(n for n, _ in spec.query)), bool(body))
        if key in seen_specs:
            return
        seen_specs.add(key)
        specs.append(spec)

    while queue and len(seen_pages) <= max_pages:
        url, page_depth = queue.pop(0)
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            continue
        content_type = response.headers.get("content-type", "")
        if "html" not in content_type.lower():
            continue
        soup = BeautifulSoup(response.text[:2_000_000], "html.parser")

        for a in soup.find_all("a", href=True):
            link = urljoin(url, a["href"]).split("#", 1)[0]
            parts = urlsplit(link)
            if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != host:
                continue
            if link.lower().endswith(STATIC_EXT):
                continue
            if parts.query:
                add_spec("GET", link, {}, None)
            if link not in seen_pages and page_depth < depth:
                seen_pages.add(link)
                queue.append((link, page_depth + 1))

        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action") or url)
            parts = urlsplit(action)
            if (parts.hostname or "").lower() != host:
                continue
            method = (form.get("method") or "GET").upper()
            is_upload = "multipart/form-data" in (form.get("enctype") or "").lower()
            fields = {}
            file_field = None
            for field in form.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name:
                    continue
                if field.name == "input" and field.get("type") == "file":
                    file_field = name
                    continue
                fields[name] = field.get("value") or "test"
            if is_upload and file_field:
                uploads.append({"url": action, "field": file_field, "fields": fields, "page": url})
                continue
            if method == "GET":
                sep = "&" if urlsplit(action).query else "?"
                add_spec("GET", action + (sep + "&".join(f"{k}={v}" for k, v in fields.items()) if fields else ""), {}, None)
            else:
                body = "&".join(f"{k}={v}" for k, v in fields.items())
                add_spec("POST", action, {"Content-Type": "application/x-www-form-urlencoded"}, body or None)

    return specs, uploads
