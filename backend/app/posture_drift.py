"""Evidence-backed posture drift from comparable, known-complete website scans."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .change_detection import compare_scans
from .finding_schema import website_security_findings


def _comparison_key(scan: dict[str, Any]) -> tuple[Any, ...] | None:
    if scan.get("crawl_complete") is not True:
        return None
    status = scan.get("status_code")
    if not isinstance(status, int) or not 200 <= status < 300:
        return None
    raw_url = str(scan.get("requested_url") or scan.get("final_url") or "")
    try:
        parts = urlsplit(raw_url)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except (ValueError, UnicodeError):
        return None
    scope = scan.get("scope_paths")
    if not isinstance(scope, list) or not scope:
        scope = ["/"]
    safe_scope = tuple(sorted({str(path) for path in scope if isinstance(path, str)}))
    if not safe_scope:
        return None
    try:
        page_limit = int(scan.get("crawl_page_limit") or 8)
    except (TypeError, ValueError):
        return None
    return (parts.scheme.lower(), parts.hostname.encode("idna").decode("ascii").lower(),
            port, parts.path or "/", safe_scope, page_limit)


def _scan_findings(scan: dict[str, Any]) -> list[dict[str, Any]]:
    entries = scan.get("security_findings")
    if isinstance(entries, list) and entries:
        return [item for item in entries if isinstance(item, dict)]
    legacy = scan.get("findings")
    if not isinstance(legacy, list):
        return []
    target = str(scan.get("final_url") or scan.get("requested_url") or "unknown target")
    return website_security_findings(legacy, target, scanner_version="legacy",
                                     observed_at=str(scan.get("scanned_at") or "") or None)


def compare_latest_complete_scans(scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare the newest pair sharing an exact scope and completed crawl."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for scan in scans:
        if not isinstance(scan, dict):
            continue
        key = _comparison_key(scan)
        if key is not None:
            groups.setdefault(key, []).append(scan)
    candidates = [
        sorted(group, key=lambda item: (str(item.get("scanned_at") or ""), str(item.get("id") or "")), reverse=True)
        for group in groups.values() if len(group) >= 2
    ]
    if not candidates:
        return {
            "available": False,
            "reason": "Run two successful, known-complete scans with the same requested URL, path scope and page budget to calculate drift.",
        }
    pair = max(candidates, key=lambda group: str(group[0].get("scanned_at") or ""))
    current, baseline = pair[0], pair[1]
    comparison = compare_scans(_scan_findings(current), _scan_findings(baseline),
                               current_complete=True, baseline_complete=True)
    summary = comparison["summary"]
    return {
        "available": True,
        "baseline_scan_id": str(baseline.get("id") or ""),
        "current_scan_id": str(current.get("id") or ""),
        "baseline_scanned_at": str(baseline.get("scanned_at") or ""),
        "current_scanned_at": str(current.get("scanned_at") or ""),
        "new_findings": summary["new"],
        "resolved_findings": summary["resolved"],
        "persistent_findings": summary["persistent"],
        "changed_findings": summary["changed"],
    }
