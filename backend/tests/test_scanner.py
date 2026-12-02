import asyncio

import pytest

from app import scanner
from app.scanner import UnsupportedContentType


def html_page(title: str, *links: str) -> bytes:
    anchors = "".join(f'<a href="{link}">{link}</a>' for link in links)
    return f"<html><head><title>{title}</title></head><body>{anchors}</body></html>".encode()


def test_origin_normalization_uses_default_ports():
    assert scanner._origin("https://Example.com/path") == ("https", "example.com", 443)
    assert scanner._origin("http://example.com:80/path") == ("http", "example.com", 80)


def test_html_content_type_validation():
    assert scanner._is_html({"content-type": "text/html; charset=utf-8"})
    assert scanner._is_html({"Content-Type": "application/xhtml+xml"})
    assert scanner._is_html({})
    assert not scanner._is_html({"content-type": "application/json"})
    assert not scanner._is_html({"content-type": "image/png"})


def test_initial_fetch_is_constrained_to_requested_origin(monkeypatch):
    observed = {}

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        observed["url"] = url
        observed["allowed_origin"] = allowed_origin
        return url, 200, {"content-type": "text/html"}, html_page("Home")

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    asyncio.run(scanner.scan_site("https://example.com/start", max_pages=1, include_reconstruction=False))

    assert observed["url"] == "https://example.com/start"
    assert observed["allowed_origin"] == ("https", "example.com", 443)


def test_recursive_crawl_records_only_observed_edges(monkeypatch):
    responses = {
        "https://example.com/": html_page("Home", "/a", "/b"),
        "https://example.com/a": html_page("Page A", "/c"),
        "https://example.com/b": html_page("Page B", "/c"),
        "https://example.com/c": html_page("Page C", "/"),
    }
    calls = []

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        calls.append(url)
        if url not in responses:
            raise AssertionError(f"Unexpected fetch: {url}")
        return url, 200, {"content-type": "text/html; charset=utf-8"}, responses[url]

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(scanner.scan_site("https://example.com", max_pages=4, include_reconstruction=False))

    assert [page.url for page in result.pages] == [
        "https://example.com/",
        "https://example.com/a",
        "https://example.com/b",
        "https://example.com/c",
    ]
    assert set((edge.source, edge.target) for edge in result.edges) == {
        ("https://example.com/", "https://example.com/a"),
        ("https://example.com/", "https://example.com/b"),
        ("https://example.com/a", "https://example.com/c"),
        ("https://example.com/b", "https://example.com/c"),
        ("https://example.com/c", "https://example.com/"),
    }
    assert len(calls) == 4


def test_crawl_respects_page_limit(monkeypatch):
    responses = {
        "https://example.com/": html_page("Home", "/a", "/b"),
        "https://example.com/a": html_page("A", "/c"),
        "https://example.com/b": html_page("B"),
    }
    calls = []

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        calls.append(url)
        return url, 200, {"content-type": "text/html"}, responses[url]

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(scanner.scan_site("https://example.com", max_pages=2, include_reconstruction=False))

    assert len(result.pages) == 2
    assert calls == ["https://example.com/", "https://example.com/a"]
    assert result.crawl_complete is False
    assert result.crawl_queued_remaining == 2
    assert any("page limit" in reason.lower() for reason in result.crawl_incomplete_reasons)


def test_crawl_is_complete_when_the_discovered_queue_is_exhausted(monkeypatch):
    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        return url, 200, {"content-type": "text/html"}, html_page("Home", "/a") if url.endswith("/") else html_page("A")

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site("https://example.com", max_pages=2, include_reconstruction=False)
    )

    assert result.crawl_complete is True
    assert result.crawl_queued_remaining == 0
    assert result.crawl_incomplete_reasons == []


def test_crawl_is_incomplete_when_a_discovered_page_cannot_be_fetched(monkeypatch):
    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        if url.endswith("/broken"):
            raise scanner.URLRejected("blocked")
        return url, 200, {"content-type": "text/html"}, html_page("Home", "/broken")

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site("https://example.com", max_pages=5, include_reconstruction=False)
    )

    assert result.crawl_complete is False
    assert result.crawl_queued_remaining == 0
    assert any("could not be fetched safely" in reason for reason in result.crawl_incomplete_reasons)


def test_passive_security_observations_cover_discovered_pages_with_correct_locations(monkeypatch):
    root_headers = {
        "content-type": "text/html",
        "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin",
        "permissions-policy": "geolocation=()",
        "strict-transport-security": "max-age=31536000",
        "x-frame-options": "DENY",
    }
    responses = {
        "https://example.com/": (root_headers, html_page("Home", "/about")),
        "https://example.com/about": (
            {"content-type": "text/html"},
            html_page("About"),
        ),
    }

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        headers, body = responses[url]
        return url, 200, headers, body

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site("https://example.com", max_pages=5, include_reconstruction=False)
    )

    by_check_and_url = {
        (item["check_id"], item["location"]["value"]): item
        for item in result.security_findings
        if item["location"]["kind"] == "url"
    }
    assert ("missing-content-security-policy", "https://example.com/about") in by_check_and_url
    assert ("missing-content-security-policy", "https://example.com/") not in by_check_and_url
    assert by_check_and_url[
        ("missing-content-security-policy", "https://example.com/about")
    ]["validation_state"] == "observed"
    assert any(
        finding.id == "missing-content-security-policy"
        for finding in result.findings
    )


def test_passive_security_observations_include_in_scope_non_html_responses(monkeypatch):
    root_headers = {
        "content-type": "text/html",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin",
        "permissions-policy": "geolocation=()",
        "strict-transport-security": "max-age=31536000",
        "x-frame-options": "DENY",
    }
    responses = {
        "https://example.com/": (root_headers, html_page("Home", "/asset.json")),
        "https://example.com/asset.json": (
            {"content-type": "application/json"},
            b'{"ok":true}',
        ),
    }

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        headers, body = responses[url]
        return url, 200, headers, body

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site("https://example.com", max_pages=5, include_reconstruction=False)
    )

    assert any(
        item["check_id"] == "missing-content-security-policy"
        and item["location"]["value"] == "https://example.com/asset.json"
        for item in result.security_findings
    )
    assert all(page.url != "https://example.com/asset.json" for page in result.pages)


def test_non_html_target_is_rejected(monkeypatch):
    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        return url, 200, {"content-type": "application/json"}, b'{"ok":true}'

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    with pytest.raises(UnsupportedContentType):
        asyncio.run(scanner.scan_site("https://example.com", include_reconstruction=False))


def test_non_html_link_is_not_added_as_a_page(monkeypatch):
    responses = {
        "https://example.com/": html_page("Home", "/data.json"),
    }

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        if url == "https://example.com/data.json":
            return url, 200, {"content-type": "application/json"}, b'{"ok":true}'
        return url, 200, {"content-type": "text/html"}, responses[url]

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(scanner.scan_site("https://example.com", max_pages=3, include_reconstruction=False))

    assert len(result.pages) == 1
    assert result.edges == []



def test_safe_fetch_rejects_off_origin_redirect_before_following(monkeypatch):
    requested_urls = []

    class RedirectResponse:
        status_code = 302
        headers = {"location": "https://outside.example/landing"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        def stream(self, method, url, headers=None, extensions=None):
            requested_urls.append(url)
            assert headers["Host"] == "example.com"
            assert extensions["sni_hostname"] == "example.com"
            return RedirectResponse()

    monkeypatch.setattr(
        scanner,
        "validate_resolved_addresses",
        lambda url: ["93.184.216.34"],
    )
    monkeypatch.setattr(scanner.httpx, "AsyncClient", FakeClient)

    with pytest.raises(scanner.URLRejected, match="original site origin"):
        asyncio.run(
            scanner.safe_fetch(
                "https://example.com/start",
                allowed_origin=scanner._origin("https://example.com"),
            )
        )

    assert requested_urls == ["https://93.184.216.34/start"]



def test_assets_and_scripts_are_collected_across_discovered_pages(monkeypatch):
    root = (
        b'<html><head><title>Home</title><script src="/root.js"></script>'
        b'</head><body><a href="/about">About</a><img src="/hero.png"></body></html>'
    )
    about = (
        b'<html><head><title>About</title><script src="/about.js"></script>'
        b'<link rel="stylesheet" href="/about.css"></head><body>'
        b'<!-- observed /wp-content/themes/site marker -->About</body></html>'
    )
    responses = {
        "https://example.com/": ({"content-type": "text/html"}, root),
        "https://example.com/about": ({"content-type": "text/html"}, about),
        "https://example.com/root.js": ({"content-type": "text/javascript"}, b'fetch("/api/home")'),
        "https://example.com/about.js": ({"content-type": "application/javascript"}, b'fetch("/api/about")'),
    }
    calls = []

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        calls.append(url)
        headers, body = responses[url]
        return url, 200, headers, body

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site("https://example.com", max_pages=2, include_reconstruction=False)
    )

    asset_pairs = {(asset["kind"], asset["url"]) for asset in result.assets}
    assert ("script", "https://example.com/root.js") in asset_pairs
    assert ("script", "https://example.com/about.js") in asset_pairs
    assert ("stylesheet", "https://example.com/about.css") in asset_pairs
    assert ("image", "https://example.com/hero.png") in asset_pairs
    assert {item["url"] for item in result.js_analysis} == {
        "https://example.com/root.js",
        "https://example.com/about.js",
    }
    assert any(item["name"] == "WordPress" for item in result.technologies)



def test_pinned_request_connects_to_ip_but_preserves_host_and_tls_identity():
    pinned_url, host_header, extensions = scanner._pinned_request(
        "https://www.example.com:8443/path?q=1",
        "93.184.216.34",
    )
    assert pinned_url == "https://93.184.216.34:8443/path?q=1"
    assert host_header == "www.example.com:8443"
    assert extensions == {"sni_hostname": "www.example.com"}


def test_pinned_request_handles_ipv6_literal():
    pinned_url, host_header, extensions = scanner._pinned_request(
        "https://[2606:4700:4700::1111]/",
        "2606:4700:4700::1111",
    )
    assert pinned_url == "https://[2606:4700:4700::1111]/"
    assert host_header == "[2606:4700:4700::1111]"
    assert extensions == {}


def test_pinned_request_rejects_invalid_resolved_address():
    with pytest.raises(scanner.URLRejected, match="invalid address"):
        scanner._pinned_request("https://example.com/", "not-an-ip")



def test_scan_result_redacts_set_cookie_values_from_persistable_headers(monkeypatch):
    import json

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        return (
            url,
            200,
            {
                "content-type": "text/html",
                "set-cookie": "sessionid=top-secret-value; Path=/; SameSite=None",
            },
            html_page("Home"),
        )

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site(
            "https://example.com",
            max_pages=1,
            include_reconstruction=False,
        )
    )

    assert "set-cookie" not in result.headers
    serialized = json.dumps(result.model_dump())
    assert "top-secret-value" not in serialized
    assert "sessionid" in serialized
    assert any(item.id == "cookie-sessionid-missing-secure" for item in result.findings)


def test_scan_result_redacts_query_strings_and_sensitive_headers(monkeypatch):
    import json

    body = (
        b'<html><head><title>Home</title><meta property="og:image" content="/meta.png?token=meta-secret">'
        b'<script src="/app.js?token=script-secret"></script>'
        b'</head><body><a href="/reset?token=reset-secret">Reset</a>'
        b'<img src="/logo.png?api_key=image-secret"></body></html>'
    )

    async def fake_safe_fetch(url: str, max_bytes: int = scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        return (
            url,
            200,
            {
                "content-type": "text/html",
                "authorization": "Bearer header-secret",
                "x-api-key": "header-api-secret",
                "location": "https://example.com/redirect?token=location-secret",
                "link": "<https://example.com/asset.js?token=link-secret>; rel=preload",
            },
            body,
        )

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(scanner.scan_site("https://example.com/start?token=start-secret", max_pages=1, include_reconstruction=True))
    serialized = json.dumps(result.model_dump())

    assert result.requested_url == "https://example.com/start"
    assert result.final_url == "https://example.com/start"
    assert all("?" not in url for url in result.page.links + result.page.scripts + result.page.images)
    assert all("?" not in asset["url"] for asset in result.assets)
    assert "authorization" not in result.headers
    assert "x-api-key" not in result.headers
    assert "?token=location-secret" not in serialized
    assert "?token=link-secret" not in serialized
    assert "?token=meta-secret" not in serialized
    assert "https://example.com/asset.js" in serialized
    assert "script-secret" not in serialized
    assert "reset-secret" not in serialized
    assert "image-secret" not in serialized
    assert "start-secret" not in serialized


def test_scope_prefixes_are_segment_aware_and_reject_traversal():
    scopes = scanner.normalize_scope_paths(["/app", "/admin/"])
    assert scanner._path_in_scope("https://example.com/app", scopes)
    assert scanner._path_in_scope("https://example.com/app/users", scopes)
    assert scanner._path_in_scope("https://example.com/admin/settings", scopes)
    assert not scanner._path_in_scope("https://example.com/application", scopes)
    assert not scanner._path_in_scope("https://example.com/public", scopes)
    with pytest.raises(scanner.URLRejected):
        scanner.normalize_scope_paths(["/app/../admin"])
    with pytest.raises(scanner.URLRejected):
        scanner.normalize_scope_paths(["/app/%252e%252e/admin"])
    with pytest.raises(scanner.URLRejected):
        scanner.normalize_scope_paths(["https://evil.example/path"])


def test_scan_rejects_start_url_outside_explicit_scope(monkeypatch):
    async def unexpected_fetch(*args, **kwargs):
        raise AssertionError("Out-of-scope target must not be fetched")

    monkeypatch.setattr(scanner, "safe_fetch", unexpected_fetch)
    with pytest.raises(scanner.URLRejected, match="Starting URL is outside"):
        asyncio.run(
            scanner.scan_site(
                "https://example.com/public",
                include_reconstruction=False,
                scope_paths=["/app"],
            )
        )


def test_crawler_does_not_fetch_or_report_pages_outside_scope(monkeypatch):
    responses = {
        "https://example.com/app": html_page("App", "/app/users", "/admin", "/application"),
        "https://example.com/app/users": html_page("Users"),
    }
    calls = []

    async def fake_safe_fetch(url, max_bytes=scanner.MAX_HTML, allowed_origin=None, allowed_paths=None):
        calls.append(url)
        headers = {"content-type": "text/html"}
        return url, 200, headers, responses[url]

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site(
            "https://example.com/app",
            max_pages=10,
            include_reconstruction=False,
            scope_paths=["/app"],
        )
    )

    assert calls == ["https://example.com/app", "https://example.com/app/users"]
    assert [page.url for page in result.pages] == [
        "https://example.com/app",
        "https://example.com/app/users",
    ]
    assert result.scope_paths == ["/app"]


def test_safe_fetch_rejects_out_of_scope_url_before_dns(monkeypatch):
    def unexpected_resolve(url):
        raise AssertionError("Out-of-scope URL must be rejected before DNS resolution")

    monkeypatch.setattr(scanner, "validate_resolved_addresses", unexpected_resolve)
    with pytest.raises(scanner.URLRejected, match="outside the approved path scope"):
        asyncio.run(
            scanner.safe_fetch(
                "https://example.com/admin",
                allowed_paths=["/app"],
            )
        )


def test_encoded_path_separators_are_not_scope_ambiguous():
    assert not scanner._path_in_scope(
        "https://example.com/app%2f..%2fadmin",
        ["/app"],
    )
    with pytest.raises(scanner.URLRejected, match="Encoded path separators"):
        scanner.normalize_scope_paths(["/app%2fadmin"])



def test_safe_fetch_rejects_redirect_outside_path_scope_before_second_request(monkeypatch):
    requested_urls = []

    class RedirectResponse:
        status_code = 302
        headers = {"location": "/admin"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        def stream(self, method, url, headers=None, extensions=None):
            requested_urls.append(url)
            return RedirectResponse()

    monkeypatch.setattr(scanner, "validate_resolved_addresses", lambda url: ["93.184.216.34"])
    monkeypatch.setattr(scanner.httpx, "AsyncClient", FakeClient)

    with pytest.raises(scanner.URLRejected, match="approved path scope"):
        asyncio.run(
            scanner.safe_fetch(
                "https://example.com/app/start",
                allowed_origin=scanner._origin("https://example.com"),
                allowed_paths=["/app"],
            )
        )

    assert requested_urls == ["https://93.184.216.34/app/start"]


def test_malformed_percent_escape_is_rejected_in_scope_prefix():
    with pytest.raises(scanner.URLRejected, match="Encoded path separators"):
        scanner.normalize_scope_paths(["/app/%zz"])


def test_active_cors_probe_is_opt_in_and_stays_in_scope(monkeypatch):
    calls = []

    async def fake_safe_fetch(url, max_bytes=scanner.MAX_HTML, allowed_origin=None,
                              allowed_paths=None, request_method="GET", extra_headers=None):
        calls.append((url, request_method, extra_headers, allowed_origin, allowed_paths))
        if request_method == "OPTIONS":
            return url, 204, {
                "access-control-allow-origin": "https://unweb-probe.invalid",
                "access-control-allow-credentials": "true",
            }, b""
        return url, 200, {"content-type": "text/html"}, html_page("Home")

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site(
            "https://example.com/app",
            max_pages=1,
            include_reconstruction=False,
            scope_paths=["/app"],
            active_checks=True,
        )
    )

    assert len(calls) == 2
    _, method, headers, origin, paths = calls[1]
    assert method == "OPTIONS"
    assert headers == {
        "Origin": "https://unweb-probe.invalid",
        "Access-Control-Request-Method": "GET",
    }
    assert origin == ("https", "example.com", 443)
    assert paths == ["/app"]
    assert any(finding.id == "cors-credentialed-origin-reflection" for finding in result.findings)
    assert any("preflight probe completed" in note for note in result.notes)


def test_active_cors_probe_failure_is_inconclusive_not_scan_fatal(monkeypatch):
    calls = 0

    async def fake_safe_fetch(url, max_bytes=scanner.MAX_HTML, allowed_origin=None,
                              allowed_paths=None, request_method="GET", extra_headers=None):
        nonlocal calls
        calls += 1
        if request_method == "OPTIONS":
            raise scanner.URLRejected("OPTIONS rejected")
        return url, 200, {"content-type": "text/html"}, html_page("Home")

    monkeypatch.setattr(scanner, "safe_fetch", fake_safe_fetch)
    result = asyncio.run(
        scanner.scan_site(
            "https://example.com/",
            max_pages=1,
            include_reconstruction=False,
            active_checks=True,
        )
    )
    assert calls == 2
    assert not any(finding.id == "cors-credentialed-origin-reflection" for finding in result.findings)
    assert any("inconclusive" in note for note in result.notes)
