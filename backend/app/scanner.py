import asyncio
import uuid
import httpx
import ipaddress
import re

from collections import deque
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit, urldefrag, unquote

from .models import PageEdge, ScanResult
from .finding_schema import website_security_findings
from .url_policy import normalize_url, validate_resolved_addresses, URLRejected
from .engines import analyze_html, analyze_security, analyze_javascript, analyze_cors_preflight

MAX_HTML = 1_500_000
MAX_SCRIPT = 500_000
TIMEOUT = httpx.Timeout(8.0, connect=4.0)
MAX_REDIRECTS = 5
UA = "UnWeb/0.1 (authorised passive analysis)"


class UnsupportedContentType(ValueError):
    """Raised when the requested target is not an HTML document."""


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def _same_origin(url: str, origin: tuple[str, str, int]) -> bool:
    try:
        return _origin(url) == origin
    except ValueError:
        return False

def _canonical_scope_path(raw: str) -> str:
    """Validate a path-only scope prefix and return a safe decoded path."""
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > 512:
        raise URLRejected("Scope paths must be absolute URL paths beginning with '/'.")
    if any(ord(char) < 32 for char in raw) or "\\" in raw:
        raise URLRejected("Scope path contains invalid characters.")
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or parts.query or parts.fragment or parts.path != raw:
        raise URLRejected("Scope entries must contain only a URL path, without query or fragment.")
    decoded = raw
    for _ in range(2):
        if re.search(r"%(?![0-9a-fA-F]{2})", decoded) or re.search(r"%(?:2f|5c)", decoded, re.IGNORECASE):
            raise URLRejected("Encoded path separators are not allowed in scope paths.")
        decoded = unquote(decoded)
        if "\\" in decoded or any(ord(char) < 32 for char in decoded):
            raise URLRejected("Scope path contains an encoded separator or control character.")
        if any(segment in {".", ".."} for segment in decoded.split("/")):
            raise URLRejected("Scope paths must not contain dot segments.")
    if "%" in decoded and decoded != raw:
        raise URLRejected("Scope path contains ambiguous nested URL encoding.")
    normalized = "/" + "/".join(segment for segment in decoded.split("/") if segment)
    if raw.endswith("/") and normalized != "/":
        normalized += "/"
    return normalized


def normalize_scope_paths(paths: list[str] | None) -> list[str]:
    if paths is None:
        return ["/"]
    if not paths or len(paths) > 20:
        raise URLRejected("Provide between 1 and 20 approved path prefixes.")
    normalized = list(dict.fromkeys(_canonical_scope_path(path) for path in paths))
    return normalized or ["/"]


def _path_in_scope(url: str, scope_paths: list[str]) -> bool:
    try:
        path = _canonical_scope_path(urlsplit(url).path or "/")
    except (URLRejected, ValueError):
        return False
    for prefix in scope_paths:
        base = prefix.rstrip("/") or "/"
        if base == "/" or path == base or path.startswith(base + "/"):
            return True
    return False


def _pinned_request(url: str, address: str) -> tuple[str, str, dict[str, str]]:
    """Build an IP-literal request while preserving Host and TLS identity."""
    parts = urlsplit(url)
    hostname = parts.hostname
    if not hostname:
        raise URLRejected("URL has no hostname.")

    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
        origin_host = hostname
    except ValueError:
        is_ip_literal = False
        try:
            origin_host = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise URLRejected("Hostname could not be encoded safely.") from exc

    try:
        ipaddress.ip_address(address)
    except ValueError as exc:
        raise URLRejected("DNS returned an invalid address.") from exc

    pinned_host = f"[{address}]" if ":" in address else address
    pinned_netloc = pinned_host
    host_header = f"[{origin_host}]" if ":" in origin_host else origin_host
    if parts.port is not None:
        pinned_netloc += f":{parts.port}"
        host_header += f":{parts.port}"

    pinned_url = urlunsplit((
        parts.scheme,
        pinned_netloc,
        parts.path or "/",
        parts.query,
        "",
    ))
    extensions: dict[str, str] = {}
    if parts.scheme == "https" and not is_ip_literal:
        # HTTPX passes this through to httpcore for SNI and certificate
        # hostname validation, while TCP connects to the validated IP.
        extensions["sni_hostname"] = origin_host
    return pinned_url, host_header, extensions


def _response_headers_for_analysis(headers) -> dict[str, str]:
    """Keep response headers useful for analysis but never expose cookie values."""
    result = {
        str(key).lower(): str(value)
        for key, value in headers.items()
        if str(key).lower() != "set-cookie"
    }
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        cookie_values = get_list("set-cookie")
        if cookie_values:
            # Internal analysis-only field. It is stripped before scan results
            # are serialized or persisted.
            result["__unweb_set_cookie_headers"] = "\n".join(cookie_values)
    return result


def _public_url(raw_url: str) -> str:
    """Return a display/persistence-safe URL without credentials or query data."""
    try:
        parts = urlsplit(str(raw_url))
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return ""
        host = parts.hostname
        netloc = f"[{host}]" if ":" in host else host
        if parts.port is not None:
            netloc += f":{parts.port}"
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))
    except (TypeError, ValueError):
        return ""


def _public_url_list(values: list[str]) -> list[str]:
    return list(dict.fromkeys(safe for value in values if (safe := _public_url(value))))


def _public_metadata(metadata: dict[str, str], base_url: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, raw_value in metadata.items():
        value = str(raw_value)
        key_lower = key.lower()
        is_url_field = any(token in key_lower for token in ("url", "image", "icon", "video", "audio"))
        if is_url_field or value.lower().startswith(("http://", "https://", "//")):
            safe_url = _public_url(urljoin(base_url, value))
            if safe_url:
                result[key] = safe_url
            continue
        result[key] = value
    return result


_URL_IN_HEADER = re.compile(r"https?://[^\s,;>]+", re.IGNORECASE)


def _public_header_value(value: str) -> str:
    return _URL_IN_HEADER.sub(
        lambda match: _public_url(match.group(0)),
        value,
    )


_SENSITIVE_PUBLIC_HEADER = re.compile(
    r"(?:authorization|proxy-authorization|cookie|set-cookie|password|secret|token|api[-_]?key|credential)",
    re.IGNORECASE,
)


def _public_response_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return response metadata without credentials or query-bearing redirects."""
    result: dict[str, str] = {}
    for raw_key, raw_value in headers.items():
        key = str(raw_key).lower()
        if key == "__unweb_set_cookie_headers" or _SENSITIVE_PUBLIC_HEADER.search(key):
            continue
        value = str(raw_value)
        if key in {"location", "content-location"}:
            safe_url = _public_url(value)
            if safe_url:
                value = safe_url
            else:
                continue
        elif key in {"link", "refresh"}:
            value = _public_header_value(value)
        result[key] = value
    return result


def _is_html(headers: dict[str, str]) -> bool:
    content_type = next(
        (value for key, value in headers.items() if key.lower() == "content-type"),
        "",
    )
    media_type = content_type.split(";", 1)[0].strip().lower()
    # Some servers omit Content-Type. Preserve the previous HTML fallback in
    # that case, but never parse a response explicitly labelled as another type.
    return not media_type or media_type in {"text/html", "application/xhtml+xml"}


async def safe_fetch(
    url: str,
    max_bytes: int = MAX_HTML,
    allowed_origin: tuple[str, str, int] | None = None,
    allowed_paths: list[str] | None = None,
    request_method: str = "GET",
    extra_headers: dict[str, str] | None = None,
):
    current = normalize_url(url)
    if allowed_paths is not None and not _path_in_scope(current, allowed_paths):
        raise URLRejected("Requested URL is outside the approved path scope.")
    for hop in range(MAX_REDIRECTS + 1):
        # Resolve and validate once, then connect to each validated IP literal
        # in turn. HTTPX never performs another DNS lookup for these requests.
        addresses = await asyncio.to_thread(validate_resolved_addresses, current)
        last_connect_error = None
        redirected = False

        for address in addresses:
            pinned_url, host_header, extensions = _pinned_request(current, address)
            try:
                async with httpx.AsyncClient(
                    timeout=TIMEOUT,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    request_headers = {
                        "User-Agent": UA,
                        "Accept": "text/html,*/*;q=0.5",
                        "Host": host_header,
                    }
                    if extra_headers:
                        request_headers.update(extra_headers)
                    async with client.stream(
                        request_method,
                        pinned_url,
                        headers=request_headers,
                        extensions=extensions,
                    ) as response:
                        if response.status_code in {301, 302, 303, 307, 308}:
                            location = response.headers.get("location")
                            if not location:
                                return current, response.status_code, _response_headers_for_analysis(response.headers), b""
                            if hop >= MAX_REDIRECTS:
                                raise URLRejected("Too many redirects.")
                            redirect_url = normalize_url(urljoin(current, location))
                            if allowed_origin is not None and not _same_origin(redirect_url, allowed_origin):
                                raise URLRejected("Redirect left the original site origin.")
                            if allowed_paths is not None and not _path_in_scope(redirect_url, allowed_paths):
                                raise URLRejected("Redirect left the approved path scope.")
                            current = redirect_url
                            redirected = True
                            break

                        chunks = []
                        total = 0
                        async for chunk in response.aiter_bytes():
                            total += len(chunk)
                            if total > max_bytes:
                                raise URLRejected(f"Response exceeded the {max_bytes} byte limit.")
                            chunks.append(chunk)
                        return current, response.status_code, _response_headers_for_analysis(response.headers), b"".join(chunks)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                last_connect_error = exc
                continue

        if redirected:
            continue
        if last_connect_error is not None:
            raise last_connect_error
        raise URLRejected("Hostname resolved to no usable addresses.")

    raise URLRejected("Too many redirects.")


async def scan_site(raw_url: str, max_pages: int = 8, include_reconstruction: bool = True, scope_paths: list[str] | None = None, active_checks: bool = False):
    start = normalize_url(raw_url)
    scope_paths = normalize_scope_paths(scope_paths)
    if not _path_in_scope(start, scope_paths):
        raise URLRejected("Starting URL is outside the approved path scope.")
    # The operator authorised the requested origin, not an arbitrary redirect target.
    # Enforce that boundary on the very first response as well as later crawl requests.
    requested_origin = _origin(start)
    final_url, status, headers, body = await safe_fetch(start, allowed_origin=requested_origin, allowed_paths=scope_paths)
    if not _is_html(headers):
        raise UnsupportedContentType("The target returned a non-HTML response. UnWeb analyses HTML pages.")

    html = body.decode("utf-8", errors="replace")
    page, assets, tech = analyze_html(final_url, html)
    page.status_code = status
    findings = analyze_security(headers, final_url)
    # Keep each passive observation tied to the response URL that produced it.
    security_observations = [(finding, final_url) for finding in findings]

    active_check_notes: list[str] = []
    if active_checks:
        # One unauthenticated, read-only CORS preflight probe. No cookies,
        # bearer tokens, or application data are sent.
        probe_origin = "https://unweb-probe.invalid"
        try:
            _, probe_status, probe_headers, _ = await safe_fetch(
                final_url,
                max_bytes=8_192,
                allowed_origin=requested_origin,
                allowed_paths=scope_paths,
                request_method="OPTIONS",
                extra_headers={
                    "Origin": probe_origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            if 200 <= probe_status < 300:
                cors_finding = analyze_cors_preflight(probe_headers, probe_origin)
                if cors_finding is not None:
                    findings.append(cors_finding)
                    security_observations.append((cors_finding, final_url))
                active_check_notes.append("Unauthenticated CORS preflight probe completed.")
            else:
                active_check_notes.append(
                    "CORS preflight probe was inconclusive because the target did not return a successful OPTIONS response."
                )
        except (URLRejected, httpx.HTTPError, OSError):
            active_check_notes.append(
                "CORS preflight probe was inconclusive because the bounded OPTIONS request could not be completed safely."
            )

    pages = [page]
    origin = _origin(final_url)
    visited = {urldefrag(final_url)[0]}
    queued = set()
    queue = deque()
    edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()

    def discover_links(source_page):
        source_url = urldefrag(source_page.url)[0]
        for link in source_page.links:
            target_url = urldefrag(link)[0]
            if not _same_origin(target_url, origin) or not _path_in_scope(target_url, scope_paths):
                continue

            edge = (source_url, target_url)
            if edge not in seen_edges:
                seen_edges.add(edge)
                edges.append(edge)

            if target_url not in visited and target_url not in queued:
                queued.add(target_url)
                queue.append(target_url)

    # Breadth-first discovery: pages found on each successfully fetched page
    # are added to the queue, while visited/queued sets prevent repeat requests.
    discover_links(page)
    crawl_incomplete_reasons: list[str] = []

    while queue and len(pages) < max_pages:
        requested_url = queue.popleft()
        queued.discard(requested_url)
        if requested_url in visited:
            continue
        visited.add(requested_url)

        try:
            fetched_url, page_status, page_headers, page_body = await safe_fetch(
                requested_url, allowed_origin=origin, allowed_paths=scope_paths
            )
        except (URLRejected, httpx.HTTPError, OSError):
            crawl_incomplete_reasons.append(
                "One or more discovered pages could not be fetched safely."
            )
            continue

        # The starting page defines the crawl boundary. Do not follow a
        # same-origin link to a different host through a redirect.
        if not _same_origin(fetched_url, origin) or not _path_in_scope(fetched_url, scope_paths):
            crawl_incomplete_reasons.append(
                "A discovered response redirected outside the approved origin or path scope."
            )
            continue

        # Inspect passive security headers and cookie attributes on every
        # discovered in-scope response, including non-HTML resources.
        page_findings = analyze_security(page_headers, fetched_url)
        findings.extend(page_findings)
        security_observations.extend(
            (finding, fetched_url) for finding in page_findings
        )
        if not _is_html(page_headers):
            continue

        final_page_url = urldefrag(fetched_url)[0]
        if final_page_url != requested_url:
            edges = [
                (source, final_page_url if target == requested_url else target)
                for source, target in edges
            ]
            seen_edges = set(edges)
            visited.add(final_page_url)

        if any(existing.url == fetched_url for existing in pages):
            continue

        page_html = page_body.decode("utf-8", errors="replace")
        discovered_page, _, page_technologies = analyze_html(fetched_url, page_html)
        discovered_page.status_code = page_status
        pages.append(discovered_page)
        for technology in page_technologies:
            if not any(existing.get("name") == technology.get("name") for existing in tech):
                tech.append(technology)
        discover_links(discovered_page)

    crawl_queued_remaining = len(queue)
    if crawl_queued_remaining:
        crawl_incomplete_reasons.append(
            "The requested page limit was reached before the discovered in-scope link queue was exhausted."
        )
    crawl_complete = not crawl_incomplete_reasons

    # Consolidate assets across every discovered HTML page, not just the
    # landing page. De-duplicate by (kind, URL) while preserving discovery order.
    asset_keys = {(item["kind"], item["url"]) for item in assets}
    for scanned_page in pages:
        for kind, urls in (
            ("script", scanned_page.scripts),
            ("stylesheet", scanned_page.stylesheets),
            ("image", scanned_page.images),
        ):
            for asset_url in urls:
                key = (kind, asset_url)
                if key not in asset_keys:
                    asset_keys.add(key)
                    assets.append({"kind": kind, "url": asset_url})

    # Analyse a bounded, de-duplicated set of same-origin scripts across all
    # scanned pages. Every script redirect remains pinned to the crawl origin.
    script_urls = list(dict.fromkeys(
        script_url
        for scanned_page in pages
        for script_url in scanned_page.scripts
        if _same_origin(script_url, origin) and _path_in_scope(script_url, scope_paths)
    ))[:20]
    js = []
    for script_url in script_urls:
        try:
            fetched_script_url, _, script_headers, script = await safe_fetch(
                script_url, MAX_SCRIPT, allowed_origin=origin, allowed_paths=scope_paths
            )
            if not _same_origin(fetched_script_url, origin) or not _path_in_scope(fetched_script_url, scope_paths):
                raise URLRejected("Script redirected outside the target origin.")
            content_type = next(
                (value for key, value in script_headers.items() if key.lower() == "content-type"),
                "",
            ).split(";", 1)[0].strip().lower()
            if content_type and not (
                "javascript" in content_type
                or "ecmascript" in content_type
                or content_type in {"text/plain", "application/octet-stream"}
            ):
                raise URLRejected("Script response did not have a recognised JavaScript content type.")
            js.append(
                analyze_javascript(
                    fetched_script_url,
                    script.decode("utf-8", errors="replace"),
                )
            )
        except (URLRejected, httpx.HTTPError, OSError):
            js.append({
                "url": script_url,
                "error": "Script could not be safely fetched or analysed.",
            })

    reconstruction = None
    public_final_url = _public_url(final_url) or "/"
    public_requested_url = _public_url(start) or public_final_url
    if include_reconstruction:
        from .rebuild import make_reconstruction
        reconstruction = make_reconstruction(public_final_url, html)

    scanned_page_urls = {scanned_page.url for scanned_page in pages}
    edges = [
        (source, target) for source, target in edges
        if source in scanned_page_urls and target in scanned_page_urls
    ]

    public_page_urls: dict[str, str] = {}
    for scanned_page in pages:
        original_url = scanned_page.url
        public_url = _public_url(original_url) or public_final_url
        public_page_urls[original_url] = public_url
        scanned_page.url = public_url
        scanned_page.links = _public_url_list(scanned_page.links)
        scanned_page.scripts = _public_url_list(scanned_page.scripts)
        scanned_page.stylesheets = _public_url_list(scanned_page.stylesheets)
        scanned_page.images = _public_url_list(scanned_page.images)
        scanned_page.metadata = _public_metadata(scanned_page.metadata, original_url)

    public_assets = []
    for asset in assets:
        public_url = _public_url(asset.get("url", ""))
        if public_url:
            public_assets.append({"kind": str(asset.get("kind", "asset")), "url": public_url})
    assets = list(dict.fromkeys((item["kind"], item["url"]) for item in public_assets))
    assets = [{"kind": kind, "url": url} for kind, url in assets]

    public_js = []
    for item in js:
        copy = dict(item)
        if "url" in copy:
            copy["url"] = _public_url(str(copy["url"]))
        if copy.get("url"):
            public_js.append(copy)
    js = public_js
    public_edges = [
        PageEdge(source=public_page_urls[source], target=public_page_urls[target])
        for source, target in edges
        if public_page_urls.get(source) and public_page_urls.get(target)
    ]

    scanned_at = datetime.now(timezone.utc).isoformat()
    return ScanResult(
        id=str(uuid.uuid4()),
        requested_url=public_requested_url,
        final_url=public_final_url,
        scope_paths=scope_paths,
        status_code=status,
        scanned_at=scanned_at,
        crawl_complete=crawl_complete,
        crawl_page_limit=max_pages,
        crawl_queued_remaining=crawl_queued_remaining,
        crawl_incomplete_reasons=crawl_incomplete_reasons,
        title=page.title,
        description=page.metadata.get("description") or page.metadata.get("og:description"),
        headers=_public_response_headers(headers),
        technologies=tech,
        assets=assets,
        page=page,
        pages=pages,
        edges=public_edges,
        findings=findings,
        security_findings=list({
            record["finding_id"]: record
            for finding, target_url in security_observations
            if (public_target_url := _public_url(target_url))
            for record in website_security_findings(
                [finding],
                public_target_url,
                scanner_version="0.2.0",
                observed_at=scanned_at,
            )
        }.values()),
        js_analysis=js,
        notes=[
            "Only public responses and delivered assets were inspected.",
            "Technology and JavaScript string matches are heuristic clues, not proof.",
            f"Crawler follows same-origin links breadth-first with a requested limit of {max_pages} pages.",
            (
                "The discovered in-scope link queue was exhausted."
                if crawl_complete
                else "The crawl was incomplete: " + " ".join(crawl_incomplete_reasons)
            ),
            "Page relationships include only links observed in fetched HTML.",
            *active_check_notes,
        ],
        reconstruction=reconstruction,
    )
