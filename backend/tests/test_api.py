from fastapi.testclient import TestClient
from fastapi import HTTPException
import io
import json
import zipfile
from pathlib import Path

import pytest

from app import database, main
from app.limits import SlidingWindowLimiter
from app.models import PageSummary, ScanResult


def make_result(
    scan_id="api-test-scan",
    *,
    crawl_complete=None,
    security_findings=None,
):
    return ScanResult(
        id=scan_id,
        requested_url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        scanned_at="2026-11-23T10:00:00+00:00",
        title="Example",
        headers={"content-type": "text/html"},
        technologies=[],
        assets=[],
        page=PageSummary(url="https://example.com/", title="Example"),
        crawl_complete=crawl_complete,
        security_findings=security_findings or [],
    )


def test_scan_api_requires_explicit_authorisation():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 4},
        )

    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "website_authorisation_required"


def test_scan_api_persists_result_and_lists_history(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "api-test.sqlite3")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(10, 60))

    observed = {}

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        observed["active_checks"] = active_checks
        return make_result()

    monkeypatch.setattr(main, "scan_site", fake_scan_site)

    with TestClient(main.app) as client:
        created = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 4, "authorised": True, "active_checks": True},
        )
        assert created.status_code == 200
        assert created.json()["id"] == "api-test-scan"
        assert observed["active_checks"] is True

        history = client.get("/api/scans?limit=10")
        assert history.status_code == 200
        assert history.json()["items"][0]["id"] == "api-test-scan"

        loaded = client.get("/api/scans/api-test-scan")
        assert loaded.status_code == 200
        assert loaded.json()["title"] == "Example"

        security = client.get("/api/scans/api-test-scan/security")
        assert security.status_code == 200
        assert security.json()["security_findings"] == []

        audit = client.get("/api/audit-events")
        assert audit.status_code == 200
        assert audit.json()["items"][0]["action"] == "website_scan.completed"


def test_scan_comparison_never_marks_findings_resolved_from_an_incomplete_crawl(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "comparison.sqlite3")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(10, 60))

    baseline_finding = {
        "finding_id": "baseline-header-finding",
        "check_id": "missing-x-frame-options",
        "source": "website",
        "target": "https://example.com/",
        "location": {"kind": "url", "value": "https://example.com/"},
        "title": "X-Frame-Options missing",
        "category": "security-headers",
        "severity": "low",
        "confidence": "high",
        "validation_state": "observed",
        "evidence": "The response did not include X-Frame-Options.",
        "impact": None,
        "preconditions": [],
        "remediation": "Set an appropriate X-Frame-Options policy.",
        "scanner_version": "0.2.0",
        "scope_id": None,
    }
    results = [
        make_result(
            "complete-baseline",
            crawl_complete=True,
            security_findings=[baseline_finding],
        ),
        make_result("limited-current", crawl_complete=False),
    ]

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        return results.pop(0)

    monkeypatch.setattr(main, "scan_site", fake_scan_site)

    with TestClient(main.app) as client:
        baseline = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 4, "authorised": True},
        )
        current = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 1, "authorised": True},
        )
        assert baseline.status_code == 200
        assert current.status_code == 200

        response = client.get(
            "/api/scans/compare",
            params={
                "baseline": "complete-baseline",
                "current": "limited-current",
            },
        )

    assert response.status_code == 200
    comparison = response.json()
    assert comparison["summary"]["resolved"] == 0
    assert comparison["summary"]["uncertain"] == 1
    assert comparison["uncertain"][0]["finding"]["finding_id"] == "baseline-header-finding"
    assert "incomplete" in comparison["uncertain"][0]["reason"].lower()


def test_scan_comparison_treats_legacy_completeness_as_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "legacy-comparison.sqlite3")

    with TestClient(main.app) as client:
        # A legacy record without crawl_complete is parsed conservatively as unknown.
        saved = make_result("legacy-scan").model_dump()
        saved.pop("crawl_complete", None)
        saved.pop("crawl_queued_remaining", None)
        saved.pop("crawl_incomplete_reasons", None)
        database.save_scan(ScanResult.model_validate(saved), "local")

        current = make_result("current-scan", crawl_complete=True)
        database.save_scan(current, "local")

        response = client.get(
            "/api/scans/compare",
            params={"baseline": "legacy-scan", "current": "current-scan"},
        )

    assert response.status_code == 200
    comparison = response.json()
    assert comparison["summary"]["baseline_complete"] is False
    assert comparison["summary"]["resolved"] == 0


def test_scan_api_returns_404_for_unknown_saved_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "missing.sqlite3")

    with TestClient(main.app) as client:
        response = client.get("/api/scans/does-not-exist")

    assert response.status_code == 404



def test_scan_api_returns_retry_after_when_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "limited.sqlite3")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(1, 60))

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        return make_result()

    monkeypatch.setattr(main, "scan_site", fake_scan_site)

    with TestClient(main.app) as client:
        first = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 4, "authorised": True},
        )
        second = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "max_pages": 4, "authorised": True},
        )

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"]
    assert second.json()["detail"]["code"] == "scan_rate_limited"



def make_repository_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "sample-project/src/app.py",
            'API_KEY="repository-secret-value-123"\neval(user_input)\n',
        )
        archive.writestr(
            "sample-project/package.json",
            json.dumps({"dependencies": {"express": "^4.18.0"}}),
        )
        archive.writestr(
            "sample-project/src/routes.py",
            "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/api/health')\ndef health(): return {'ok': True}\n",
        )
    return buffer.getvalue()


def repository_headers(**extra):
    return {
        "Content-Type": "application/zip",
        "X-UnWeb-Authorised": "true",
        "X-Repository-Filename": "sample-project.zip",
        **extra,
    }


def test_repository_scan_api_returns_redacted_report_and_persists_owner_scoped_history(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "repository-api.sqlite3")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(main, "REPOSITORY_SCAN_LIMITER", SlidingWindowLimiter(5, 60))
    identity = {"X-UnWeb-Auth-Token": "test-proxy-secret", "X-UnWeb-Auth-User": "alice"}
    with TestClient(main.app) as client:
        response = client.post(
            "/api/repository-scans",
            content=make_repository_zip(),
            headers=repository_headers(**identity),
        )
        assert response.status_code == 200
        report = response.json()
        assert report["repository"] == "sample-project"
        assert report["files_scanned"] == 3
        assert any(item["source"] == "repository" for item in report["security_findings"])
        assert any(item["path"] == "/api/health" for item in report["route_inventory"])
        assert any(item["id"] == "python-dynamic-evaluation" for item in report["findings"])
        assert any(item["name"] == "express" for item in report["dependency_inventory"])
        assert any(item["method"] == "GET" and item["path"] == "/api/health" for item in report["route_inventory"])
        assert "repository-secret-value-123" not in response.text
        assert report["report_id"]
        assert report["scanned_at"]

        history = client.get("/api/repository-reports?limit=10", headers=identity)
        assert history.status_code == 200
        assert history.json()["items"][0]["report_id"] == report["report_id"]
        assert history.json()["items"][0]["finding_count"] == len(report["findings"])

        detail = client.get(f"/api/repository-reports/{report['report_id']}", headers=identity)
        assert detail.status_code == 200
        assert detail.json()["repository"] == "sample-project"
        assert "repository-secret-value-123" not in detail.text

        other_user = {"X-UnWeb-Auth-Token": "test-proxy-secret", "X-UnWeb-Auth-User": "bob"}
        forbidden_detail = client.get(f"/api/repository-reports/{report['report_id']}", headers=other_user)
        assert forbidden_detail.status_code == 404


def test_repository_scan_api_requires_explicit_authorisation():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/repository-scans",
            content=make_repository_zip(),
            headers={"Content-Type": "application/zip"},
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "repository_authorisation_required"


def test_repository_scan_api_rejects_non_zip_media_type():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/repository-scans",
            content=b"not a zip",
            headers={
                "Content-Type": "text/plain",
                "X-UnWeb-Authorised": "true",
            },
        )
    assert response.status_code == 415


def test_repository_scan_api_rejects_invalid_zip():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/repository-scans",
            content=b"not a zip",
            headers=repository_headers(),
        )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "invalid_repository_archive"


def test_repository_scan_api_enforces_streamed_upload_size(monkeypatch):
    monkeypatch.setattr(main, "MAX_ARCHIVE_BYTES", 32)
    payload = b"x" * 64
    with TestClient(main.app) as client:
        response = client.post(
            "/api/repository-scans",
            content=payload,
            headers=repository_headers(),
        )
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "repository_archive_too_large"


def test_repository_scan_api_rate_limits_uploads(monkeypatch):
    monkeypatch.setattr(main, "REPOSITORY_SCAN_LIMITER", SlidingWindowLimiter(1, 60))
    with TestClient(main.app) as client:
        first = client.post(
            "/api/repository-scans",
            content=make_repository_zip(),
            headers=repository_headers(),
        )
        second = client.post(
            "/api/repository-scans",
            content=make_repository_zip(),
            headers=repository_headers(),
        )
    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"]
    assert second.json()["detail"]["code"] == "repository_scan_rate_limited"


def test_github_repository_scan_requires_explicit_authorisation():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/github-repository-scans",
            json={"repository_url": "https://github.com/owner/repo"},
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "repository_authorisation_required"


def test_github_repository_scan_fails_closed_when_shared_rate_limit_store_is_unavailable(monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    class UnavailableLimiter:
        def check(self, key):
            raise RedisConnectionError("redis unavailable")

    monkeypatch.setattr(main, "REPOSITORY_SCAN_LIMITER", UnavailableLimiter())
    with TestClient(main.app) as client:
        response = client.post(
            "/api/github-repository-scans",
            json={
                "repository_url": "https://github.com/owner/repo",
                "authorised": True,
            },
        )

    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.json()["detail"]["code"] == "rate_limit_store_unavailable"


def test_github_repository_scan_returns_report_pinned_to_commit(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "github-repository-api.sqlite3")
    async def fake_fetch(repository_url, ref, destination):
        Path(destination).write_bytes(make_repository_zip())
        return {
            "provider": "github",
            "full_name": "owner/repo",
            "requested_ref": ref or "main",
            "default_branch": "main",
            "commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "archive_bytes": len(make_repository_zip()),
        }

    monkeypatch.setattr(main, "fetch_github_repository_archive", fake_fetch)
    monkeypatch.setattr(main, "REPOSITORY_SCAN_LIMITER", SlidingWindowLimiter(5, 60))
    with TestClient(main.app) as client:
        response = client.post(
            "/api/github-repository-scans",
            json={
                "repository_url": "https://github.com/owner/repo",
                "ref": "main",
                "authorised": True,
            },
        )

    assert response.status_code == 200
    report = response.json()
    assert report["repository"] == "owner/repo"
    assert report["source"]["commit_sha"] == "0123456789abcdef0123456789abcdef01234567"
    assert report["source"]["requested_ref"] == "main"
    assert report["report_id"]
    assert report["scanned_at"]
    assert database.get_repository_report(report["report_id"], "local")["source"]["commit_sha"] == report["source"]["commit_sha"]
    assert any(item["source"] == "repository" for item in report["security_findings"])
    assert any(item["id"] == "python-dynamic-evaluation" for item in report["findings"])
    assert "repository-secret-value-123" not in response.text


def test_github_repository_scan_rejects_invalid_repository_url():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/github-repository-scans",
            json={
                "repository_url": "https://github.com.evil.test/owner/repo",
                "authorised": True,
            },
        )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "invalid_github_repository_url"



def test_dependency_advisory_api_requires_authorisation():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/dependency-advisories",
            json={"packages": [{"name": "requests", "ecosystem": "PyPI", "version": "2.31.0"}]},
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "dependency_advisory_authorisation_required"


def test_dependency_advisory_api_rejects_invalid_package_versions():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/dependency-advisories",
            json={
                "authorised": True,
                "packages": [{"name": "requests", "ecosystem": "PyPI", "version": ""}],
            },
        )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "invalid_dependency_batch"


def test_dependency_advisory_api_returns_provider_results(monkeypatch):
    async def fake_query(packages):
        assert packages == [{"name": "requests", "ecosystem": "PyPI", "version": "2.31.0"}]
        return {
            "provider": "OSV",
            "packages_checked": 1,
            "packages_with_advisories": 1,
            "advisory_matches": 1,
            "results": [{"package": "requests", "ecosystem": "PyPI", "version": "2.31.0", "advisory_count": 1, "advisories": [{"id": "GHSA-test"}]}],
            "limitations": [],
        }

    monkeypatch.setattr(main, "query_advisories", fake_query)
    monkeypatch.setattr(main, "ADVISORY_LOOKUP_LIMITER", SlidingWindowLimiter(10, 60))
    with TestClient(main.app) as client:
        response = client.post(
            "/api/dependency-advisories",
            json={
                "authorised": True,
                "packages": [{"name": "requests", "ecosystem": "PyPI", "version": "2.31.0"}],
            },
        )
    assert response.status_code == 200
    assert response.json()["provider"] == "OSV"
    assert response.json()["advisory_matches"] == 1


def test_scan_api_passes_explicit_path_scope_to_scanner(monkeypatch, tmp_path):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scoped.sqlite3")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(10, 60))
    observed = {}

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        observed["scope_paths"] = scope_paths
        result = make_result()
        result.scope_paths = scope_paths or ["/"]
        return result

    monkeypatch.setattr(main, "scan_site", fake_scan_site)
    with TestClient(main.app) as client:
        response = client.post(
            "/api/scans",
            json={
                "url": "https://example.com/app",
                "max_pages": 4,
                "authorised": True,
                "scope_paths": ["/app", "/api/v1"],
            },
        )

    assert response.status_code == 200
    assert observed["scope_paths"] == ["/app", "/api/v1"]
    assert response.json()["scope_paths"] == ["/app", "/api/v1"]


def test_scan_api_rejects_empty_path_scope():
    with TestClient(main.app) as client:
        response = client.post(
            "/api/scans",
            json={
                "url": "https://example.com/",
                "authorised": True,
                "scope_paths": [],
            },
        )
    assert response.status_code == 422


def test_auth_proxy_rejects_missing_or_invalid_identity(monkeypatch):
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    with TestClient(main.app) as client:
        missing = client.get("/api/scans")
        invalid = client.get("/api/scans", headers={
            "X-UnWeb-Auth-Token": "wrong",
            "X-UnWeb-Auth-User": "alice",
        })
        accepted = client.get("/api/scans", headers={
            "X-UnWeb-Auth-Token": "test-proxy-secret",
            "X-UnWeb-Auth-User": "alice",
        })
    assert missing.status_code == 401
    assert missing.json()["detail"]["code"] == "authentication_required"
    assert invalid.status_code == 401
    assert accepted.status_code == 200


def test_scan_history_and_detail_are_isolated_by_authenticated_user(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "ownership.sqlite3")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        return make_result()
    monkeypatch.setattr(main, "scan_site", fake_scan_site)
    def headers(user):
        return {"X-UnWeb-Auth-Token": "test-proxy-secret", "X-UnWeb-Auth-User": user}
    with TestClient(main.app) as client:
        created = client.post("/api/scans", json={"url":"https://example.com/", "authorised":True}, headers=headers("alice"))
        assert created.status_code == 200
        alice_history = client.get("/api/scans", headers=headers("alice"))
        bob_history = client.get("/api/scans", headers=headers("bob"))
        bob_detail = client.get("/api/scans/api-test-scan", headers=headers("bob"))
    assert len(alice_history.json()["items"]) == 1
    assert bob_history.json()["items"] == []
    assert bob_detail.status_code == 404


def test_auth_gateway_allows_cors_preflight_without_identity(monkeypatch):
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    with TestClient(main.app) as client:
        response = client.options(
            "/api/scans",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-unweb-auth-token,x-unweb-auth-user",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_scan_rate_limit_is_scoped_to_authenticated_user(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "user-limits.sqlite3")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(1, 60))

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        result = make_result()
        result.id = url
        result.requested_url = url
        result.final_url = url
        result.page.url = url
        return result

    monkeypatch.setattr(main, "scan_site", fake_scan_site)
    def headers(user):
        return {"X-UnWeb-Auth-Token": "test-proxy-secret", "X-UnWeb-Auth-User": user}
    with TestClient(main.app) as client:
        alice_first = client.post("/api/scans", json={"url":"https://example.com/a", "authorised":True}, headers=headers("alice"))
        alice_second = client.post("/api/scans", json={"url":"https://example.com/b", "authorised":True}, headers=headers("alice"))
        bob_first = client.post("/api/scans", json={"url":"https://example.com/c", "authorised":True}, headers=headers("bob"))

    assert alice_first.status_code == 200
    assert alice_second.status_code == 429
    assert bob_first.status_code == 200


def test_scan_api_fails_closed_when_shared_rate_limit_store_is_unavailable(monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    class UnavailableLimiter:
        def check(self, key):
            raise RedisConnectionError("redis unavailable")

    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", UnavailableLimiter())
    with TestClient(main.app) as client:
        response = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "authorised": True},
        )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "rate_limit_store_unavailable"
    assert response.headers["retry-after"] == "5"


def test_production_startup_requires_authentication_secret(monkeypatch):
    monkeypatch.setattr(main, "UNWEB_ENV", "production")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "")
    monkeypatch.setattr(main, "REDIS_CLIENT", None)
    with pytest.raises(RuntimeError, match="UNWEB_AUTH_PROXY_SECRET"):
        with TestClient(main.app):
            pass


def test_production_startup_requires_shared_redis(monkeypatch):
    monkeypatch.setattr(main, "UNWEB_ENV", "production")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "x" * 64)
    monkeypatch.setattr(main, "REDIS_CLIENT", None)
    with pytest.raises(RuntimeError, match="UNWEB_REDIS_URL"):
        with TestClient(main.app):
            pass


def test_target_dns_challenge_and_verification_flow_is_owner_scoped(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "target-api.sqlite3")
    monkeypatch.setattr(main, "TARGET_AUTH_LIMITER", SlidingWindowLimiter(10, 60))
    with TestClient(main.app) as client:
        created = client.post(
            "/api/targets/challenges",
            json={"hostname": "Example.com", "ports": [443], "scope_paths": ["/app"]},
        )
        assert created.status_code == 200
        challenge = created.json()
        assert challenge["hostname"] == "example.com"
        assert challenge["record_name"] == "_unweb-verification.example.com"
        assert challenge["record_type"] == "TXT"
        assert challenge["record_value"].startswith("unweb-verification=")

        monkeypatch.setattr(main, "lookup_target_dns_txt", lambda hostname: [challenge["record_value"]])
        verified = client.post(f"/api/targets/challenges/{challenge['challenge_id']}/verify")
        assert verified.status_code == 200
        target = verified.json()
        assert target["hostname"] == "example.com"
        assert target["scope_paths"] == ["/app"]

        listed = client.get("/api/targets")
        assert listed.status_code == 200
        assert listed.json()["items"][0]["target_id"] == target["target_id"]

        revoked = client.post(f"/api/targets/{target['target_id']}/revoke")
        assert revoked.status_code == 200
        assert revoked.json()["revoked"] is True
        assert client.get("/api/targets").json()["items"] == []


def test_target_dns_challenge_rejects_ip_addresses_and_malformed_hosts():
    with TestClient(main.app) as client:
        ip = client.post("/api/targets/challenges", json={"hostname": "8.8.8.8"})
        malformed = client.post("/api/targets/challenges", json={"hostname": "https://example.com/path"})
    assert ip.status_code == 422
    assert malformed.status_code == 422


def test_target_verification_requires_dns_txt_proof(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "target-missing-proof.sqlite3")
    monkeypatch.setattr(main, "TARGET_AUTH_LIMITER", SlidingWindowLimiter(10, 60))
    monkeypatch.setattr(main, "lookup_target_dns_txt", lambda hostname: [])
    with TestClient(main.app) as client:
        created = client.post("/api/targets/challenges", json={"hostname": "example.com"})
        challenge_id = created.json()["challenge_id"]
        response = client.post(f"/api/targets/challenges/{challenge_id}/verify")
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "target_dns_proof_missing"


def test_verified_target_scope_rejects_other_hosts_ports_and_broader_paths(monkeypatch):
    target = {
        "target_id": "target-1",
        "hostname": "example.com",
        "ports": [443],
        "scope_paths": ["/app"],
    }
    monkeypatch.setattr(main.database, "get_authorized_target", lambda target_id, owner_id, now: target)
    from app.models import ScanRequest
    allowed = ScanRequest(url="https://example.com/app/users", authorised=True, scope_paths=["/app/users"], target_id="target-1")
    main._enforce_verified_target(allowed, "alice")

    cases = [
        ScanRequest(url="https://other.example.com/app", authorised=True, scope_paths=["/app"], target_id="target-1"),
        ScanRequest(url="https://example.com:8443/app", authorised=True, scope_paths=["/app"], target_id="target-1"),
        ScanRequest(url="https://example.com/app", authorised=True, scope_paths=["/"], target_id="target-1"),
    ]
    for payload in cases:
        with pytest.raises(HTTPException) as error:
            main._enforce_verified_target(payload, "alice")
        assert error.value.status_code == 403


def test_scan_result_records_verified_target_id(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scan-target-id.sqlite3")
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(10, 60))

    async def fake_scan_site(url, max_pages, include_reconstruction, scope_paths=None, active_checks=False):
        return make_result()

    monkeypatch.setattr(main, "scan_site", fake_scan_site)
    with TestClient(main.app) as client:
        created = client.post(
            "/api/scans",
            json={"url": "https://example.com/app", "authorised": True, "scope_paths": ["/app"], "target_id": "verified-target-123"},
        )
        loaded = client.get("/api/scans/api-test-scan")
    assert created.status_code == 200
    assert created.json()["target_id"] == "verified-target-123"
    assert loaded.status_code == 200
    assert loaded.json()["target_id"] == "verified-target-123"


def test_production_scan_api_requires_verified_target_before_scanning(tmp_path, monkeypatch):
    class FakeRedis:
        def ping(self):
            return True
        def eval(self, *args):
            return 0

    monkeypatch.setattr(database, "DB_PATH", tmp_path / "production-target-required.sqlite3")
    monkeypatch.setattr(main, "UNWEB_ENV", "production")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "x" * 64)
    monkeypatch.setattr(main, "REDIS_CLIENT", FakeRedis())
    async def unexpected_scan(*args, **kwargs):
        raise AssertionError("scanner must not run without a verified target")
    monkeypatch.setattr(main, "scan_site", unexpected_scan)

    with TestClient(main.app) as client:
        response = client.post(
            "/api/scans",
            json={"url": "https://example.com/", "authorised": True},
            headers={"X-UnWeb-Auth-Token": "x" * 64, "X-UnWeb-Auth-User": "alice"},
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "verified_target_required"


def test_readiness_returns_ready_when_database_and_redis_are_healthy(monkeypatch):
    class FakeRedis:
        def __init__(self):
            self.pings = 0
        def ping(self):
            self.pings += 1
            return True

    monkeypatch.setattr(main, "UNWEB_ENV", "production")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "x" * 64)
    redis = FakeRedis()
    monkeypatch.setattr(main, "REDIS_CLIENT", redis)
    with TestClient(main.app) as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert redis.pings == 2


def test_readiness_returns_503_when_redis_fails_after_startup(monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    class FlakyRedis:
        def __init__(self):
            self.pings = 0
        def ping(self):
            self.pings += 1
            if self.pings > 1:
                raise RedisConnectionError("redis unavailable")
            return True

    monkeypatch.setattr(main, "UNWEB_ENV", "production")
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "x" * 64)
    monkeypatch.setattr(main, "REDIS_CLIENT", FlakyRedis())
    with TestClient(main.app) as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "service_not_ready"


def test_readiness_returns_503_when_database_is_unavailable(monkeypatch):
    import sqlite3

    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    monkeypatch.setattr(database, "check_database", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("offline")))
    with TestClient(main.app) as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "service_not_ready"


def test_auth_middleware_only_exempts_exact_health_routes(monkeypatch):
    monkeypatch.setattr(main, "AUTH_PROXY_SECRET", "x" * 64)
    monkeypatch.setattr(main, "UNWEB_ENV", "development")
    with TestClient(main.app) as client:
        live = client.get("/api/health")
        ready = client.get("/api/health/ready")
        lookalike = client.get("/api/health-private")
    assert live.status_code == 200
    assert ready.status_code == 200
    assert lookalike.status_code == 401


def test_browser_job_queue_capacity_is_reported_as_429(monkeypatch):
    class FakeRedis:
        def ping(self):
            return True

    monkeypatch.setattr(main, "REDIS_CLIENT", FakeRedis())
    monkeypatch.setattr(main, "_configure_rate_limiters", lambda client: None)
    monkeypatch.setattr(main, "SCAN_RATE_LIMITER", SlidingWindowLimiter(10, 60))
    monkeypatch.setattr(main, "_enforce_verified_target", lambda payload, owner_id: None)

    def reject_job(*args, **kwargs):
        raise main.browser_jobs.BrowserJobCapacityError("queue full")

    monkeypatch.setattr(main.browser_jobs, "create_job", reject_job)
    with TestClient(main.app) as client:
        response = client.post(
            "/api/browser-jobs",
            json={
                "url": "https://example.com/",
                "target_id": "target-1",
                "authorised": True,
            },
        )

    assert response.status_code == 429
    assert response.headers["retry-after"] == "5"
    assert response.json()["detail"]["code"] == "browser_queue_capacity_reached"


def test_browser_worker_health_reports_missing_configuration(monkeypatch):
    monkeypatch.setattr(main, "REDIS_CLIENT", None)
    with TestClient(main.app) as client:
        response = client.get("/api/health/browser-worker")
    assert response.status_code == 503
    assert response.json()["status"] == "not_configured"


@pytest.mark.parametrize(
    ("heartbeat", "ttl", "status_code", "expected"),
    [
        ("worker-1", 42, 200, "online"),
        (None, -2, 503, "offline"),
        ("worker-1", 0, 503, "offline"),
    ],
)
def test_browser_worker_health_reports_heartbeat_state(
    monkeypatch, heartbeat, ttl, status_code, expected
):
    class FakeRedis:
        def ping(self):
            return True

        def get(self, key):
            assert key == "unweb:browser-worker:heartbeat"
            return heartbeat

        def ttl(self, key):
            assert key == "unweb:browser-worker:heartbeat"
            return ttl

    monkeypatch.setattr(main, "REDIS_CLIENT", FakeRedis())
    with TestClient(main.app) as client:
        response = client.get("/api/health/browser-worker")
    assert response.status_code == status_code
    assert response.json()["status"] == expected
