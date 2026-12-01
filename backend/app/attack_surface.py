"""Attack surface intelligence graph.

The graph is built exclusively from records the platform actually stores:
website scans, repository reports, verified target authorisations and the
findings, dependencies, technologies and assets those records contain.

Two rules govern the whole module:

1. Nothing is invented.  A node only exists when a stored record mentions the
   asset, and an edge only exists when a stored record links two things.
2. Every edge states whether the relationship is *confirmed* (the link is
   present in the stored record) or *inferred* (the link follows from a
   documented deterministic rule), and it carries the evidence it was derived
   from.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

#: The kinds of node the graph can contain.
NODE_KINDS = (
    "target",
    "scan",
    "repository",
    "dependency",
    "finding",
    "host",
    "application",
)

#: Edge relationships the graph can contain.
EDGE_RELATIONSHIPS = (
    "scans",
    "authorises",
    "contains",
    "declares",
    "exposes",
    "reports",
)

#: The maximum number of scans considered when building the graph.
MAX_SCANS = 50
#: The maximum number of repository reports considered.
MAX_REPORTS = 50
#: The maximum number of dependencies represented as nodes.
MAX_DEPENDENCY_NODES = 400
#: The maximum number of findings represented as nodes.
MAX_FINDING_NODES = 600
#: The maximum number of hosts represented as nodes.
MAX_HOST_NODES = 200
#: The maximum number of technology nodes.
MAX_APPLICATION_NODES = 100

_URL_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", re.IGNORECASE)


def _get(record: Any, key: str, default: Any = None) -> Any:
    if isinstance(record, Mapping):
        return record.get(key, default)
    return getattr(record, key, default)


def _stable_id(prefix: str, *parts: Any) -> str:
    """Return a stable identifier for a node."""
    identity = json.dumps([str(part) for part in parts], separators=(",", ":"))
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
    return f"{prefix}:{digest}"


def _hostname_of(url: str) -> str:
    """Return the lower case hostname of a URL, or an empty string."""
    if not url:
        return ""
    try:
        parts = urlsplit(url if "//" in url else f"//{url}")
    except ValueError:
        return ""
    hostname = (parts.hostname or "").lower().rstrip(".")
    return hostname


def _is_hostname(value: str) -> bool:
    """Return whether a string looks like a hostname."""
    return bool(value) and len(value) <= 253 and bool(_URL_HOST_RE.match(value))


class AttackSurfaceGraphBuilder:
    """Builds an attack surface graph from stored records."""

    def __init__(self) -> None:
        self._nodes: dict[str, dict[str, Any]] = {}
        self._edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    # ── Node and edge primitives ─────────────────────────────────────
    def add_node(
        self,
        node_id: str,
        kind: str,
        label: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> str:
        """Add or update a node and return its identifier."""
        if kind not in NODE_KINDS:
            raise ValueError(f"Unknown node kind '{kind}'.")
        existing = self._nodes.get(node_id)
        if existing is None:
            self._nodes[node_id] = {
                "id": node_id,
                "kind": kind,
                "label": label,
                "attributes": dict(attributes or {}),
            }
        else:
            if attributes:
                existing["attributes"].update(dict(attributes))
            if not existing.get("label"):
                existing["label"] = label
        return node_id

    def add_edge(
        self,
        source: str,
        target: str,
        relationship: str,
        *,
        confidence: str,
        evidence: str,
        provenance: str,
    ) -> None:
        """Add an edge between two nodes.

        ``confidence`` must be ``confirmed`` or ``inferred``.  Every edge
        records the evidence it was derived from and the record it came from.
        """
        if relationship not in EDGE_RELATIONSHIPS:
            raise ValueError(f"Unknown edge relationship '{relationship}'.")
        if confidence not in {"confirmed", "inferred"}:
            raise ValueError(f"Unknown edge confidence '{confidence}'.")
        if source not in self._nodes or target not in self._nodes:
            raise ValueError("An edge must connect two known nodes.")
        key = (source, target, relationship)
        if key in self._edges:
            return
        self._edges[key] = {
            "source": source,
            "target": target,
            "relationship": relationship,
            "confidence": confidence,
            "evidence": evidence,
            "provenance": provenance,
        }

    # ── Builders for each record type ─────────────────────────────────
    def add_target(self, target: Mapping[str, Any]) -> str:
        """Add a verified target authorisation as a node."""
        target_id = str(target.get("target_id") or "")
        hostname = str(target.get("hostname") or "")
        if not target_id or not hostname:
            return ""
        node_id = f"target:{target_id}"
        self.add_node(
            node_id,
            "target",
            hostname,
            {
                "hostname": hostname,
                "ports": list(target.get("ports") or []),
                "scope_paths": list(target.get("scope_paths") or []),
                "verified_at": target.get("verified_at"),
                "expires_at": target.get("expires_at"),
            },
        )
        return node_id

    def add_scan(self, scan: Mapping[str, Any]) -> str:
        """Add a website scan and the assets it observed."""
        scan_id = str(scan.get("id") or "")
        if not scan_id:
            return ""
        final_url = str(scan.get("final_url") or scan.get("requested_url") or "")
        node_id = f"scan:{scan_id}"
        self.add_node(
            node_id,
            "scan",
            final_url or scan_id,
            {
                "scan_id": scan_id,
                "requested_url": scan.get("requested_url"),
                "final_url": final_url,
                "title": scan.get("title"),
                "status_code": scan.get("status_code"),
                "scanned_at": scan.get("scanned_at"),
                "target_id": scan.get("target_id"),
            },
        )

        # Hosts are confirmed by the stored URL of the scan and its pages.
        hosts: dict[str, str] = {}
        if final_url:
            hostname = _hostname_of(final_url)
            if _is_hostname(hostname):
                hosts[hostname] = final_url
        for page in scan.get("pages") or []:
            page_url = str(_get(page, "url", "") or "")
            hostname = _hostname_of(page_url)
            if _is_hostname(hostname):
                hosts.setdefault(hostname, page_url)

        for hostname, page_url in list(hosts.items())[:MAX_HOST_NODES]:
            host_node = _stable_id("host", hostname)
            self.add_node(
                host_node,
                "host",
                hostname,
                {
                    "hostname": hostname,
                    "example_url": page_url,
                },
            )
            self.add_edge(
                node_id,
                host_node,
                "scans",
                confidence="confirmed",
                evidence=f"The scan {scan_id} stored a page at {page_url}.",
                provenance=f"scan:{scan_id}",
            )

        # The verified target that authorised the scan is a confirmed link.
        target_id = scan.get("target_id")
        if target_id:
            target_node = f"target:{target_id}"
            if target_node in self._nodes:
                self.add_edge(
                    target_node,
                    node_id,
                    "authorises",
                    confidence="confirmed",
                    evidence=f"The scan {scan_id} references verified target {target_id}.",
                    provenance=f"scan:{scan_id}",
                )

        # Technologies are confirmed by the stored technology inventory.
        for technology in (scan.get("technologies") or [])[:MAX_APPLICATION_NODES]:
            name = str(_get(technology, "name", "") or "")
            if not name:
                continue
            application_node = _stable_id("application", name.lower())
            self.add_node(
                application_node,
                "application",
                name,
                {
                    "name": name,
                    "version": _get(technology, "version"),
                    "category": _get(technology, "category"),
                },
            )
            self.add_edge(
                node_id,
                application_node,
                "exposes",
                confidence="confirmed",
                evidence=f"The scan {scan_id} recorded the technology {name}.",
                provenance=f"scan:{scan_id}",
            )

        # Findings are confirmed by the stored finding list.
        self._add_findings(
            scan.get("security_findings") or [],
            owner_node=node_id,
            provenance=f"scan:{scan_id}",
            default_target=final_url,
        )
        if not scan.get("security_findings"):
            self._add_findings(
                scan.get("findings") or [],
                owner_node=node_id,
                provenance=f"scan:{scan_id}",
                default_target=final_url,
            )
        return node_id

    def add_repository_report(self, report: Mapping[str, Any]) -> str:
        """Add a repository report and the dependencies and findings it holds."""
        report_id = str(report.get("report_id") or "")
        repository = str(report.get("repository") or "repository")
        if not report_id:
            return ""
        node_id = f"repository:{report_id}"
        self.add_node(
            node_id,
            "repository",
            repository,
            {
                "report_id": report_id,
                "repository": repository,
                "scanner_version": report.get("scanner_version"),
                "files_scanned": report.get("files_scanned"),
                "truncated": bool(report.get("truncated")),
                "scanned_at": report.get("scanned_at"),
            },
        )

        for dependency in (report.get("dependency_inventory") or [])[:MAX_DEPENDENCY_NODES]:
            name = str(_get(dependency, "name", "") or "")
            if not name:
                continue
            ecosystem = str(_get(dependency, "ecosystem", "") or "")
            version = _get(dependency, "resolved_version") or _get(dependency, "version_constraint")
            dependency_node = _stable_id("dependency", ecosystem.lower(), name.lower())
            self.add_node(
                dependency_node,
                "dependency",
                name,
                {
                    "name": name,
                    "ecosystem": ecosystem,
                    "version": version,
                    "dependency_group": _get(dependency, "dependency_group"),
                },
            )
            self.add_edge(
                node_id,
                dependency_node,
                "declares",
                confidence="confirmed",
                evidence=f"The repository report {report_id} lists {name} in its dependency inventory.",
                provenance=f"repository_report:{report_id}",
            )

        findings = report.get("security_findings") or []
        if not findings:
            findings = report.get("findings") or []
        self._add_findings(
            findings,
            owner_node=node_id,
            provenance=f"repository_report:{report_id}",
            default_target=repository,
        )
        return node_id

    def _add_findings(
        self,
        findings: Sequence[Any],
        *,
        owner_node: str,
        provenance: str,
        default_target: str,
    ) -> None:
        """Add finding nodes and the confirmed link back to their owner."""
        for finding in list(findings)[:MAX_FINDING_NODES]:
            finding_id = str(_get(finding, "finding_id", "") or _get(finding, "id", "") or "")
            if not finding_id:
                continue
            severity = str(_get(finding, "severity", "info") or "info")
            check_id = str(_get(finding, "check_id", "") or _get(finding, "id", "") or "unknown-check")
            title = str(_get(finding, "title", "") or check_id)
            node_id = _stable_id("finding", finding_id)
            self.add_node(
                node_id,
                "finding",
                title,
                {
                    "finding_id": finding_id,
                    "check_id": check_id,
                    "severity": severity,
                    "confidence": _get(finding, "confidence"),
                    "validation_state": _get(finding, "validation_state"),
                    "category": _get(finding, "category"),
                    "target": str(_get(finding, "target", "") or default_target),
                    "location": _get(finding, "location"),
                },
            )
            self.add_edge(
                owner_node,
                node_id,
                "reports",
                confidence="confirmed",
                evidence=f"The stored record for {provenance} contains the finding '{title}'.",
                provenance=provenance,
            )

    def link_repository_to_target(self, report: Mapping[str, Any], target_node_ids: Sequence[str]) -> None:
        """Link a repository report to a verified target when the names agree.

        This is an *inferred* relationship: the report does not state that it
        belongs to the target, the connection is inferred from the hostname
        appearing in the repository name.
        """
        report_id = str(report.get("report_id") or "")
        repository = str(report.get("repository") or "").lower()
        if not report_id or not repository:
            return
        report_node = f"repository:{report_id}"
        for target_node in target_node_ids:
            target = self._nodes.get(target_node)
            if not target:
                continue
            hostname = str(target["attributes"].get("hostname") or "").lower()
            if not hostname:
                continue
            if hostname in repository or repository in hostname:
                self.add_edge(
                    target_node,
                    report_node,
                    "contains",
                    confidence="inferred",
                    evidence=(
                        f"The repository name '{repository}' contains the verified hostname '{hostname}'. "
                        "The stored report does not state this relationship explicitly."
                    ),
                    provenance=f"repository_report:{report_id}",
                )

    # ── Result ────────────────────────────────────────────────────────
    def build(self, generated_at: str) -> dict[str, Any]:
        """Return the graph document."""
        nodes = sorted(self._nodes.values(), key=lambda node: (node["kind"], node["id"]))
        edges = sorted(
            self._edges.values(),
            key=lambda edge: (edge["relationship"], edge["source"], edge["target"]),
        )
        by_kind: dict[str, int] = {}
        for node in nodes:
            by_kind[node["kind"]] = by_kind.get(node["kind"], 0) + 1
        by_relationship: dict[str, int] = {}
        confirmed = 0
        inferred = 0
        for edge in edges:
            by_relationship[edge["relationship"]] = by_relationship.get(edge["relationship"], 0) + 1
            if edge["confidence"] == "confirmed":
                confirmed += 1
            else:
                inferred += 1
        return {
            "generated_at": generated_at,
            "nodes": nodes,
            "edges": edges,
            "summary": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "nodes_by_kind": by_kind,
                "edges_by_relationship": by_relationship,
                "confirmed_edges": confirmed,
                "inferred_edges": inferred,
            },
        }


def build_attack_surface_graph(
    *,
    scans: Sequence[Mapping[str, Any]],
    repository_reports: Sequence[Mapping[str, Any]],
    targets: Sequence[Mapping[str, Any]],
    generated_at: str,
) -> dict[str, Any]:
    """Build the attack surface graph for one authenticated user.

    Every argument must already be scoped to the authenticated user.  The
    function performs no database access of its own, which keeps it simple to
    test and guarantees that no record outside the supplied scope can appear.
    """
    builder = AttackSurfaceGraphBuilder()

    target_nodes: list[str] = []
    for target in targets:
        node_id = builder.add_target(target)
        if node_id:
            target_nodes.append(node_id)

    for report in repository_reports:
        builder.add_repository_report(report)
    for scan in scans:
        builder.add_scan(scan)
    for report in repository_reports:
        builder.link_repository_to_target(report, target_nodes)

    return builder.build(generated_at)
