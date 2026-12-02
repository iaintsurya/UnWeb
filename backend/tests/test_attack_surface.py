"""Tests for the attack surface intelligence graph."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import database, main
from app.attack_surface import build_attack_surface_graph
from app.models import PageSummary, ScanResult


def make_scan(
    scan_id: str = "graph-scan",
    *,
    url: str = "https://example.com/",
    target_id: str | None = None,
    technologies: list[dict] | None = None,
    pages: list[PageSummary] | None = None,
    security_findings: list[dict] | None = None,
) -> ScanResult:
    """Build a stored scan result for the tests."""
    return ScanResult(
        id=scan_id,
        requested_url=url,
        final_url=url,
        scope_paths=["/"],
        target_id=target_id,
        status_code=200,
        scanned_at="2026-12-02T00:00:00+00:00",
        title="Example",
        headers={"content-type": "text/html"},
        technologies=technologies if technologies is not None else [{"name": "nginx", "version": "1.25"}],
        assets=[],
        page=PageSummary(url=url, title="Example"),
        pages=pages if pages is not None else [PageSummary(url=url, title="Example")],
        security_findings=security_findings or [],
    )


def make_report(
    report_id: str = "graph-report",
    *,
    repository: str = "example-repo",
    findings: list[dict] | None = None,
    dependencies: list[dict] | None = None,
) -> dict:
    """Build a stored repository report payload for the tests."""
    return {
        "report_id": report_id,
        "repository": repository,
        "scanner_version": "0.2.0",
        "findings": findings or [],
        "security_findings": findings or [],
        "dependency_inventory": dependencies
        if dependencies is not None
        else [{"name": "requests", "ecosystem": "pypi", "resolved_version": "2.31.0"}],
        "route_inventory": [],
        "files_scanned": 10,
        "truncated": False,
        "scanned_at": "2026-12-02T00:00:00+00:00",
    }


def make_target(target_id: str = "target-1", hostname: str = "example.com") -> dict:
    """Build a verified target record for the tests."""
    return {
        "target_id": target_id,
        "hostname": hostname,
        "ports": [443],
        "scope_paths": ["/"],
        "verified_at": "2026-12-02T00:00:00+00:00",
        "expires_at": "2027-12-02T00:00:00+00:00",
    }


class TestGraphStructure:
    """The graph is built from real records."""

    def test_scan_produces_a_scan_node(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert any(node["kind"] == "scan" for node in graph["nodes"])

    def test_scan_produces_a_host_node(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        hosts = [node for node in graph["nodes"] if node["kind"] == "host"]
        assert hosts
        assert hosts[0]["attributes"]["hostname"] == "example.com"

    def test_scan_produces_a_technology_node(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        applications = [node for node in graph["nodes"] if node["kind"] == "application"]
        assert applications
        assert applications[0]["label"] == "nginx"

    def test_repository_report_produces_a_dependency_node(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report()],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        dependencies = [node for node in graph["nodes"] if node["kind"] == "dependency"]
        assert dependencies
        assert dependencies[0]["attributes"]["name"] == "requests"
        assert dependencies[0]["attributes"]["ecosystem"] == "pypi"

    def test_repository_report_produces_a_finding_node(self):
        findings = [
            {
                "finding_id": "unw_finding_1",
                "check_id": "weak-hash",
                "source": "repository",
                "target": "example-repo",
                "location": {"kind": "file", "path": "app.py", "line": 4},
                "title": "Weak hash function",
                "category": "source-analysis",
                "severity": "medium",
                "confidence": "medium",
                "validation_state": "suspected",
                "evidence": "md5 is used",
            }
        ]
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report(findings=findings)],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        finding_nodes = [node for node in graph["nodes"] if node["kind"] == "finding"]
        assert finding_nodes
        assert finding_nodes[0]["attributes"]["severity"] == "medium"

    def test_target_produces_a_target_node(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        target_nodes = [node for node in graph["nodes"] if node["kind"] == "target"]
        assert target_nodes
        assert target_nodes[0]["attributes"]["hostname"] == "example.com"

    def test_summary_counts_match_the_graph(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[make_report()],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["summary"]["node_count"] == len(graph["nodes"])
        assert graph["summary"]["edge_count"] == len(graph["edges"])

    def test_generated_at_is_returned(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["generated_at"] == "2026-12-02T00:00:00+00:00"

    def test_empty_graph_is_valid(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["nodes"] == []
        assert graph["edges"] == []
        assert graph["summary"]["node_count"] == 0


class TestEdgeConfidence:
    """Confirmed and inferred relationships are distinguished."""

    def test_scan_to_host_edge_is_confirmed(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        host_edges = [edge for edge in graph["edges"] if edge["relationship"] == "scans"]
        assert host_edges
        assert host_edges[0]["confidence"] == "confirmed"

    def test_repository_to_dependency_edge_is_confirmed(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report()],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        dependency_edges = [edge for edge in graph["edges"] if edge["relationship"] == "declares"]
        assert dependency_edges
        assert dependency_edges[0]["confidence"] == "confirmed"

    def test_target_to_repository_edge_is_inferred(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report(repository="example.com-site")],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        contains_edges = [edge for edge in graph["edges"] if edge["relationship"] == "contains"]
        assert contains_edges
        assert contains_edges[0]["confidence"] == "inferred"

    def test_inferred_edge_states_that_it_was_inferred(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report(repository="example.com-site")],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        contains_edges = [edge for edge in graph["edges"] if edge["relationship"] == "contains"]
        assert "does not state this relationship explicitly" in contains_edges[0]["evidence"]

    def test_unrelated_repository_gets_no_inferred_edge(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[make_report(repository="totally-different")],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert [edge for edge in graph["edges"] if edge["relationship"] == "contains"] == []

    def test_every_edge_carries_evidence_and_provenance(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[make_report()],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["edges"]
        for edge in graph["edges"]:
            assert edge["evidence"]
            assert edge["provenance"]

    def test_confirmed_and_inferred_counts_are_reported(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[make_report(repository="example.com-site")],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["summary"]["confirmed_edges"] >= 1
        assert graph["summary"]["inferred_edges"] >= 1

    def test_every_edge_connects_known_nodes(self):
        graph = build_attack_surface_graph(
            scans=[make_scan().model_dump()],
            repository_reports=[make_report()],
            targets=[make_target()],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        node_ids = {node["id"] for node in graph["nodes"]}
        for edge in graph["edges"]:
            assert edge["source"] in node_ids
            assert edge["target"] in node_ids


class TestGraphEndpoint:
    """The API endpoint returns the graph for the authenticated user."""

    def test_endpoint_returns_an_empty_graph_when_nothing_is_stored(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-empty.sqlite3")
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        assert payload["nodes"] == []
        assert payload["edges"] == []
        assert payload["summary"]["node_count"] == 0

    def test_endpoint_includes_a_saved_scan(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-scan.sqlite3")
        database.initialize_database()
        database.save_scan(make_scan("stored-scan"), "local")
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        assert any(node["kind"] == "scan" for node in payload["nodes"])

    def test_endpoint_includes_a_saved_repository_report(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-report.sqlite3")
        database.initialize_database()
        database.save_repository_report(
            "stored-report",
            make_report(),
            "local",
            "2026-12-02T00:00:00+00:00",
        )
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        assert any(node["kind"] == "repository" for node in payload["nodes"])
        assert any(node["kind"] == "dependency" for node in payload["nodes"])

    def test_endpoint_is_bounded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-limit.sqlite3")
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface?limit=1000")
        assert response.status_code == 422

    def test_endpoint_rejects_a_limit_below_one(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-limit.sqlite3")
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface?limit=0")
        assert response.status_code == 422


class TestGraphIsolation:
    """One user never sees another user's records."""

    def test_another_users_scan_is_not_included(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-isolation.sqlite3")
        database.initialize_database()
        database.save_scan(make_scan("other-users-scan"), "somebody-else")
        database.save_scan(make_scan("my-scan"), "local")
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        scan_ids = {
            node["attributes"].get("scan_id")
            for node in payload["nodes"]
            if node["kind"] == "scan"
        }
        assert "my-scan" in scan_ids
        assert "other-users-scan" not in scan_ids

    def test_another_users_repository_report_is_not_included(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-isolation-report.sqlite3")
        database.initialize_database()
        database.save_repository_report(
            "other-report",
            make_report("other-report", repository="secret-project"),
            "somebody-else",
            "2026-12-02T00:00:00+00:00",
        )
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        labels = {node["label"] for node in payload["nodes"]}
        assert "secret-project" not in labels

    def test_another_users_target_is_not_included(self, tmp_path, monkeypatch):
        monkeypatch.setattr(database, "DB_PATH", tmp_path / "graph-isolation-target.sqlite3")
        database.initialize_database()
        with database._connection() as connection:
            connection.execute(
                """INSERT INTO authorized_targets
                (target_id, owner_id, hostname, ports_json, scope_paths_json, verified_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    "other-target",
                    "somebody-else",
                    "secret.example",
                    "[443]",
                    '["/"]',
                    "2026-12-02T00:00:00+00:00",
                    "2027-12-02T00:00:00+00:00",
                ),
            )
        with TestClient(main.app) as client:
            response = client.get("/api/attack-surface")
        assert response.status_code == 200
        payload = response.json()
        labels = {node["label"] for node in payload["nodes"]}
        assert "secret.example" not in labels

    def test_graph_builder_never_invents_assets(self):
        graph = build_attack_surface_graph(
            scans=[],
            repository_reports=[],
            targets=[],
            generated_at="2026-12-02T00:00:00+00:00",
        )
        assert graph["nodes"] == []
        assert graph["edges"] == []


if __name__ == "__main__":
    pytest.main([__file__])
