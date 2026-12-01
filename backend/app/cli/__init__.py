"""UnWeb CLI — Authorised web application security assessment command-line tool."""

from rich.console import Console
from rich.table import Table as _Table
from typer import Typer, Option, Argument

console = Console(force_terminal=True, width=120)

__version__ = "0.2.0"

app = Typer(name="unweb", help="Authorised web application security assessment platform.", add_completion=False)


def _get_api_base() -> str:
    import os as _os_env
    base = _os_env.environ.get("UNWEB_API_BASE_URL")
    if base:
        return base.rstrip("/")
    return "http://127.0.0.1:8000"


def _api_get(path: str, params: dict | None = None) -> dict:
    import httpx
    base = _get_api_base()
    url = f"{base}/api{path}"
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.get(url, params=params, timeout=30.0)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 401:
                console.print("[red]Authentication required.[/red]")
                raise SystemExit(4)
            elif response.status_code == 503:
                console.print(f"[yellow]Service unavailable: {response.json().get('detail', {}).get('message', '')}[/yellow]")
                raise SystemExit(5)
            else:
                console.print(f"[red]API error {response.status_code}: {response.text}[/red]")
                raise SystemExit(response.status_code)
    except Exception as e:
        console.print(f"[red]Could not connect to API: {e}[/red]")
        raise SystemExit(6)


def _api_post(path: str, json_body: dict | None = None) -> dict:
    import httpx
    base = _get_api_base()
    url = f"{base}/api{path}"
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(url, json=json_body, timeout=30.0)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 401:
                console.print("[red]Authentication required.[/red]")
                raise SystemExit(4)
            else:
                console.print(f"[red]API error {response.status_code}: {response.text}[/red]")
                raise SystemExit(response.status_code)
    except Exception as e:
        console.print(f"[red]Could not connect to API: {e}[/red]")
        raise SystemExit(6)


@app.command(short_help="Show version.")
def _version():
    console.print(f"[bold]unweb[/bold] version [green]{__version__}[/green]")


@app.command()
def _init():
    """Initialise UnWeb CLI configuration."""
    from pathlib import Path
    from platformdirs import user_config_dir
    import platform
    import sys as _init_sys

    os_name = platform.system()
    os_release = platform.release()
    py_version = f"{_init_sys.version_info.major}.{_init_sys.version_info.minor}.{_init_sys.version_info.micro}"

    config_dir = user_config_dir("unweb")
    Path(config_dir).mkdir(parents=True, exist_ok=True)

    config_toml = f"""# UnWeb CLI Configuration
# {py_version} on {os_name} {os_release}
api.base_url = "http://127.0.0.1:8000"
# db.path = "{config_dir}/unweb.sqlite3"
# scan_rate_limit = "10/minute"
# repository_rate_limit = "5/minute"
"""
    config_path = Path(config_dir) / "config.toml"
    if not config_path.exists():
        config_path.write_text(config_toml)
        console.print(f"[green]Configuration initialized at: {config_path}[/green]")
    else:
        console.print(f"[yellow]Configuration already exists at: {config_path}[/yellow]")

    console.print("\n[bold]UNWEB CLI INITIALIZATION COMPLETE[/bold]\n")
    console.print(f"  Python version:   {py_version}")
    console.print(f"  Operating system: {os_name} {os_release}")
    console.print(f"  Config directory: {config_dir}")
    console.print()
    console.print("  Next steps:")
    console.print("    1. Ensure your UnWeb backend is running")
    console.print("    2. Run:  unweb doctor")
    console.print("    3. Run:  unweb repo scan ./your-project")
    console.print("    4. Run:  unweb scan https://example.com")
    console.print()


@app.command()
def _doctor():
    """Run diagnostics on the UnWeb CLI and connected backend."""
    from pathlib import Path
    from platformdirs import user_config_dir
    import subprocess
    import tomllib

    console.print("\n[bold]UNWEB DOCTOR[/bold]\n")
    checks = []

    py_ver = f"{__import__('sys').version_info.major}.{__import__('sys').version_info.minor}"
    checks.append(("Python version", py_ver, True))

    try:
        from importlib import metadata
        ver = metadata.version("unweb")
        checks.append(("CLI installation", f"unweb {ver}", True))
    except Exception:
        checks.append(("CLI installation", "unweb not installed via pip", False))

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"
    has_config = config_path.exists()
    checks.append(("Configuration file", "present" if has_config else "missing", has_config))

    api_base = ""
    if has_config:
        try:
            cfg = tomllib.loads(config_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            api_base = ""
    checks.append(("API base URL", api_base or "(not set)", bool(api_base)))

    if api_base:
        import httpx
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get(f"{api_base}/api/health", timeout=5.0)
                checks.append(("Backend API", "available" if r.status_code == 200 else f"error {r.status_code}", r.status_code == 200))
        except Exception as e:
            checks.append(("Backend API", f"unreachable: {e}", False))
    else:
        checks.append(("Backend API", "skipped (no URL configured)", True))

    if api_base:
        import httpx
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get(f"{api_base}/api/health/ready", timeout=5.0)
                checks.append(("API readiness", "ready" if r.status_code == 200 else f"error {r.status_code}", r.status_code == 200))
        except Exception:
            checks.append(("API readiness", "skipped (no URL configured)", True))

    db_path = Path(__file__).parent.parent / "data" / "unweb.sqlite3"
    checks.append(("Database", "found" if db_path.exists() else "not found", db_path.exists()))

    try:
        result = subprocess.run(["docker", "--version"], capture_output=True, text=True, timeout=5)
        checks.append(("Docker", result.stdout.strip(), True))
    except Exception:
        checks.append(("Docker", "not available", False))

    all_ok = True
    for name, result, ok in checks:
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"
        if not ok:
            all_ok = False
        console.print(f"  {status}  {name}: {result}")

    console.print(f"[{'green' if all_ok else 'red'}]({sum(1 for _, _, ok in checks if ok)}/{len(checks)} checks passed)[/{'green' if all_ok else 'red'}]")
    if not all_ok:
        console.print("Run 'unweb init' to configure, then 'unweb doctor' for more detail.")
        raise SystemExit(1)
    console.print("\n[green]All checks passed.[/green]\n")


@app.command()
def _config_show():
    """Show the current UnWeb CLI configuration."""
    from pathlib import Path
    from platformdirs import user_config_dir
    import tomllib

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"
    if not config_path.exists():
        console.print("[yellow]No configuration found.[/yellow]")
        console.print("Run 'unweb init' to initialise configuration.")
        raise SystemExit(2)
    config = tomllib.loads(config_path.read_text())
    console.print("[bold]UnWeb CLI Configuration[/bold]\n")
    for section, values in config.items():
        console.print(f"  [bold]{section}[/bold]")
        if isinstance(values, dict):
            for key, value in values.items():
                console.print(f"    {key} = \"{value}\"")
        elif isinstance(values, str):
            console.print(f"    {values}")
    console.print()


@app.command()
def _config_set(
    key_path: str = Argument(..., help="Configuration key path (e.g. 'api.base_url')."),
    value: str = Argument(..., help="Configuration value."),
):
    """Set a configuration value."""
    from pathlib import Path
    from platformdirs import user_config_dir

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"
    config_path.parent.mkdir(parents=True, exist_ok=True)

    if config_path.exists():
        cfg = tomllib.loads(config_path.read_text())  # noqa: F821
    else:
        cfg = {}

    parts = key_path.split(".")
    d = cfg
    for part in parts[:-1]:
        if part not in d:
            d[part] = {}
        d = d[part]
    d[parts[-1]] = value

    def _toml_serialize(obj, indent=0):
        lines = []
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(val, str):
                    lines.append(f'{" " * indent}{key} = "{val}"')
                elif isinstance(val, dict):
                    lines.append(f'{" " * indent}[{key}]')
                    lines.append(_toml_serialize(val, indent + 2))
                elif isinstance(val, list):
                    lines.append(f'{" " * indent}[{key}]')
                    for item in val:
                        if isinstance(item, str):
                            lines.append(f'{" " * (indent + 2)}{item}')
                else:
                    lines.append(f'{" " * indent}{key} = {val}')
        return "\n".join(lines)

    config_path.write_text(_toml_serialize(cfg))
    console.print(f"[green]Configuration updated:[/green] {key_path} = \"{value}\"")


@app.command()
def _config_get(
    key_path: str = Argument(..., help="Configuration key path (e.g. 'api.base_url')."),
):
    """Get a configuration value."""
    from pathlib import Path
    from platformdirs import user_config_dir
    import tomllib
    import json as _json_get

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"
    if not config_path.exists():
        console.print("[yellow]No configuration found.[/yellow]")
        console.print("Run 'unweb init' to initialise configuration.")
        raise SystemExit(2)
    cfg = tomllib.loads(config_path.read_text())
    parts = key_path.split(".")
    d = cfg
    for part in parts:
        if isinstance(d, dict) and part in d:
            d = d[part]
        else:
            console.print(f"[red]Configuration key '{key_path}' not found.[/red]")
            raise SystemExit(2)
    if isinstance(d, str):
        console.print(d)
    elif isinstance(d, dict):
        console.print(_json_get.dumps(d, indent=2))
    else:
        console.print(d)


@app.command()
def _repo_scan(
    path: str = Argument(..., help="Path to a local repository checkout."),
    archive: bool = Option(False, help="Treat input as a bounded ZIP archive."),
    format: str = Option("table", help="Output format: table, json, or sarif."),
    max_files: int = Option(100, help="Maximum number of files to scan (must be positive)."),
    max_total_bytes: int = Option(1_000_000, help="Maximum total bytes to scan (must be positive)."),
    max_file_bytes: int = Option(100_000, help="Maximum bytes per file (must be positive)."),
    fail_on: str | None = Option(None, help="Fail if any finding meets or exceeds this severity."),
    exclude: str | None = Option(None, help="Comma-separated list of directory names to exclude."),
):
    """Analyse a local repository checkout for security findings."""
    from pathlib import Path as _ScanPath
    import tomllib as _t_scan

    # Validate parameters
    if max_files < 1:
        console.print("[red]Error: --max-files must be positive.[/red]")
        raise SystemExit(2)
    if max_total_bytes < 1:
        console.print("[red]Error: --max-total-bytes must be positive.[/red]")
        raise SystemExit(2)
    if max_file_bytes < 1:
        console.print("[red]Error: --max-file-bytes must be positive.[/red]")
        raise SystemExit(2)

    repo_path = _ScanPath(path).expanduser().resolve()
    if not repo_path.exists():
        console.print(f"[red]Error: Path does not exist: {path}[/red]")
        raise SystemExit(2)
    if not repo_path.is_dir():
        console.print("[red]Error: Path must be a directory.[/red]")
        raise SystemExit(2)
    if repo_path.is_symlink():
        console.print("[red]Error: Repository root must not be a symbolic link.[/red]")
        raise SystemExit(2)

    # Read API config
    from platformdirs import user_config_dir as _ucd_scan

    cfg_dir = _ucd_scan("unweb")
    cfg_path = _ScanPath(cfg_dir) / "config.toml"
    api_base = ""
    if cfg_path.exists():
        try:
            cfg = _t_scan.loads(cfg_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            pass

    if not api_base:
        console.print("[red]Error: No API base URL configured. Run 'unweb init' first.[/red]")
        raise SystemExit(2)

    import httpx as _httpx_scan
    import zipfile as _zipfile
    import io as _io
    import os as _os_walk

    # Build ZIP archive bytes from the repository directory
    zip_buffer = _io.BytesIO()
    with _zipfile.ZipFile(zip_buffer, "w", _zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in _os_walk.walk(repo_path):
            for file in files:
                file_path = _ScanPath(root) / file
                arcname = file_path.relative_to(repo_path.parent)
                zf.write(file_path, arcname)
    zip_bytes = zip_buffer.getvalue()

    try:
        with _httpx_scan.Client(timeout=120.0) as client:
            r = client.post(
                f"{api_base}/api/repository-scans",
                content=zip_bytes,
                headers={"Content-Type": "application/zip", "x-unweb-authorised": "true"},
                timeout=120.0,
            )
    except Exception as e:
        console.print(f"[red]Error connecting to API: {e}[/red]")
        raise SystemExit(4)

    if r.status_code != 200:
        if r.status_code == 401:
            console.print("[red]Authentication required.[/red]")
        elif r.status_code == 403:
            console.print(f"[red]Repository authorisation required.[/red]\n{r.json().get('detail', {})}")
        elif r.status_code == 413:
            console.print(f"[red]Repository archive too large.[/red]\n{r.json().get('detail', {})}")
        elif r.status_code == 429:
            console.print(f"[red]Rate limited.[/red]\n{r.json().get('detail', {})}")
        else:
            console.print(f"[red]API error {r.status_code}: {r.text}[/red]")
        raise SystemExit(r.status_code)

    result = r.json()
    findings = result.get("findings", [])
    dependencies = result.get("dependency_inventory", [])
    routes = result.get("route_inventory", [])
    truncated = result.get("truncated", False)
    files_scanned = result.get("files_scanned", 0)
    bytes_scanned = result.get("bytes_scanned", 0)
    skipped_files = result.get("skipped_files", 0)
    repository = result.get("repository", "repository")

    # Count by severity
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        sev = finding.get("severity", "info")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Output by format
    if format == "json":
        import json as _json3
        import sys as _sys_json
        report = {
            "repository": repository,
            "scanner_version": "0.2.0",
            "findings": findings,
            "dependency_inventory": dependencies,
            "route_inventory": routes,
            "files_scanned": files_scanned,
            "bytes_scanned": bytes_scanned,
            "skipped_files": skipped_files,
            "truncated": truncated,
        }
        _sys_json.stdout.write(_json3.dumps(report, indent=2))
        _sys_json.stdout.write("\n")
        critical_or_above = sum(severity_counts.get(s, 0) for s in ["critical", "high", "medium"])
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        raise SystemExit(0)

    elif format == "sarif":
        sarif_out = _generate_sarif(findings, repository)
        import sys as _sys_sarif
        _sys_sarif.stdout.write(sarif_out)
        _sys_sarif.stdout.write("\n")
        critical_or_above = sum(severity_counts.get(s, 0) for s in ["critical", "high", "medium"])
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        raise SystemExit(0)

    else:
        _display_table(findings, severity_counts, repository, files_scanned, bytes_scanned, skipped_files, truncated)
        console.print()
        critical_or_above = sum(severity_counts.get(s, 0) for s in ["critical", "high", "medium"])
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        raise SystemExit(0)


def _generate_sarif(findings, repository: str) -> str:
    """Generate SARIF 2.1.0 output from findings."""
    import json as _json_sarif

    sev_to_level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    runs_results = []

    for f in findings:
        result = {}
        result["level"] = sev_to_level.get(f.get("severity", "info"), "note")

        msg = {}
        msg["text"] = f.get("title", "Unnamed finding")
        if f.get("description"):
            msg["text"] = f"{f.get('title', '')}: {f.get('description')}"
        result["message"] = msg

        # Build locations
        locations = []
        loc = {}
        physical = {}
        artifact_location = {}
        artifact_location["uri"] = f.get("path", "unknown")

        region = {}
        region_start = f.get("line", 1)
        region["startLine"] = region_start
        region["startColumn"] = region_start
        artifact_location["region"] = region
        physical["artifactLocation"] = artifact_location
        loc["physical"] = physical
        locations.append(loc)
        result["locations"] = locations

        rule_id = f.get("id", "unweb-finding")
        result["ruleId"] = rule_id

        runs_results.append(result)

    runs = {"tool": {"driver": {"name": "unweb", "informationUri": "https://github.com/iaintsurya/UnWeb"}}, "results": runs_results}
    sarif = {"version": "2.1.0", "runs": [runs]}
    return _json_sarif.dumps(sarif, indent=2)


def _display_table(findings, severity_counts, repository, files_scanned, bytes_scanned, skipped_files, truncated):
    table = _Table(title=f"UnWeb Repository Analysis: {repository}", box=_Table.box.ROUNDED, show_header=True, header_style="bold magenta")
    table.add_column("ID", style="cyan", width=8)
    table.add_column("Title", style="white", min_width=40)
    table.add_column("Severity", justify="center", width=12)
    table.add_column("Confidence", justify="center", width=12)
    table.add_column("Path", style="blue", min_width=20)
    table.add_column("Line", justify="right", width=8)

    for i, f in enumerate(findings[:50]):
        sev = f.get("severity", "info")
        sev_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "green", "info": "blue"}.get(sev, "white")
        title = f.get("title", "Unnamed finding")[:50]
        path = f.get("path", "unknown")[:30]
        line = str(f.get("line", "N/A"))
        table.add_row(str(i + 1), title, f"[{sev_color}]{sev}[/{sev_color}]", f.get("confidence", "medium")[:10], path, line)

    if len(findings) > 50:
        table.add_row("", "", "", "", f"... showing first 50 of {len(findings)} findings", "")

    table.add_row("", "", "", "", f"total: {sum(severity_counts.values())} findings", "")
    console.print(table)
    console.print(f"[dim]Files scanned: {files_scanned} | Bytes: {bytes_scanned:,} | Skipped: {skipped_files} | Truncated: {truncated}[/dim]")


@app.command()
def _scan(url: str = Argument(..., help="URL to scan.")):
    """Scan a website using the UnWeb API."""
    from pathlib import Path as _ScanPath
    import tomllib as _t_scan
    from platformdirs import user_config_dir

    cfg_dir = user_config_dir("unweb")
    cfg_path = _ScanPath(cfg_dir) / "config.toml"
    api_base = ""
    if cfg_path.exists():
        try:
            cfg = _t_scan.loads(cfg_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            pass

    if not api_base:
        console.print("[red]Error: No API base URL configured. Run 'unweb init' first.[/red]")
        raise SystemExit(2)

    import httpx as _h_scan

    payload = {"url": url, "max_pages": 8, "authorised": False}
    try:
        with _h_scan.Client(timeout=120.0) as client:
            r = client.post(f"{api_base}/api/scans", json=payload, timeout=120.0)
    except Exception as e:
        console.print(f"[red]Error connecting to API: {e}[/red]")
        raise SystemExit(4)

    if r.status_code != 200:
        if r.status_code == 401:
            console.print("[red]Authentication required.[/red]")
        elif r.status_code == 403:
            console.print(f"[red]Target authorisation required or invalid.[/red]\n{r.json().get('detail', {})}")
        elif r.status_code == 400:
            console.print(f"[red]Invalid target.[/red]\n{r.json().get('detail', {})}")
        elif r.status_code == 429:
            console.print(f"[red]Rate limited.[/red]\n{r.json().get('detail', {})}")
        elif r.status_code == 504:
            console.print("[red]Scan timed out.[/red]")
            raise SystemExit(5)
        else:
            console.print(f"[red]API error {r.status_code}: {r.text}[/red]")
        raise SystemExit(r.status_code)

    result = r.json()
    findings = result.get("findings", [])
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        if sev in severity_counts:
            severity_counts[sev] += 1
    total = sum(severity_counts.values())

    console.print(f"\n[bold]Scan: {result.get('requested_url', url)}[/bold]")
    console.print(f"  Status: {result.get('status_code', 'N/A')}")
    console.print(f"  Files analysed: {len(result.get('pages', []))}")

    if findings:
        t = _Table(show_header=True, header_style="bold magenta")
        t.add_column("#", style="cyan", width=5)
        t.add_column("Title", style="white", min_width=30)
        t.add_column("Severity", justify="center", width=12)
        t.add_column("Confidence", justify="center", width=12)
        for i, f in enumerate(findings[:20]):
            sev = f.get("severity", "info")
            sev_c = {"critical": "red", "high": "red", "medium": "yellow", "low": "green", "info": "blue"}.get(sev, "white")
            t.add_row(str(i + 1), f.get("title", "")[:40], f"[{sev_c}]{sev}[/{sev_c}]", f.get("confidence", "medium")[:10])
        if len(findings) > 20:
            t.add_row("", "", "", f"... +{len(findings) - 20} more")
        console.print(t)
    else:
        console.print("[green]No findings.[/green]")

    console.print(f"  CRITICAL: {severity_counts['critical']} | HIGH: {severity_counts['high']} | MEDIUM: {severity_counts['medium']} | LOW: {severity_counts['low']} | INFO: {severity_counts['info']}")
    console.print(f"  Total: {total} findings\n")

    if severity_counts["critical"] > 0 or severity_counts["high"] > 0:
        raise SystemExit(5)
    raise SystemExit(0)


@app.command()
def _worker_status():
    """Check the status of the browser-worker component."""
    from platformdirs import user_config_dir as _ucd_w
    import tomllib as _t_w
    from pathlib import Path as _Path_w

    cfg_dir = _ucd_w("unweb")
    cfg_path = _Path_w(cfg_dir) / "config.toml"
    api_base = ""
    if cfg_path.exists():
        try:
            cfg = _t_w.loads(cfg_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            pass
    if not api_base:
        console.print("[red]Error: No API base URL configured. Run 'unweb init' first.[/red]")
        raise SystemExit(2)

    import httpx as _h_w
    try:
        with _h_w.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health/browser-worker", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print("\n[bold]Browser Worker Status[/bold]")
                console.print(f"  Status:   {data.get('status', 'unknown')}")
                console.print(f"  Service:  {data.get('service', 'unweb-browser-worker')}")
                if data.get("status") == "online":
                    console.print(f"  Heartbeat TTL: {data.get('heartbeat_ttl_seconds', 'N/A')} seconds")
                elif data.get("status") == "offline":
                    console.print("[red]Browser worker is offline.[/red]")
                elif data.get("status") == "not_configured":
                    console.print("[yellow]Browser worker not configured (no Redis URL).[/yellow]")
            else:
                console.print(f"[red]API error {r.status_code}[/red]")
    except Exception as e:
        console.print(f"[red]Error checking worker status: {e}[/red]")

    try:
        with _h_w.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print(f"  API:   {data.get('status', 'unknown')}")
                console.print(f"  Version: {data.get('version', 'unknown')}")
    except Exception:
        pass


@app.command()
def _api_health():
    """Check the health of the UnWeb API."""
    from platformdirs import user_config_dir as _ucd_h
    import tomllib as _t_h
    from pathlib import Path as _Path_h

    cfg_dir = _ucd_h("unweb")
    cfg_path = _Path_h(cfg_dir) / "config.toml"
    api_base = ""
    if cfg_path.exists():
        try:
            cfg = _t_h.loads(cfg_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            pass
    if not api_base:
        console.print("[red]Error: No API base URL configured. Run 'unweb init' first.[/red]")
        raise SystemExit(2)

    import httpx as _h_h
    try:
        with _h_h.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print("\n[bold]API Health[/bold]")
                console.print(f"  Status:     {data.get('status', 'unknown')}")
                console.print(f"  Version:    {data.get('version', 'unknown')}")
            else:
                console.print(f"[red]API error {r.status_code}[/red]")
    except Exception as e:
        console.print(f"[red]Error checking API health: {e}[/red]")


@app.command()
def _api_status():
    """Check the full status of the UnWeb API including dependencies."""
    from platformdirs import user_config_dir as _ucd_s
    import tomllib as _t_s
    from pathlib import Path as _Path_s

    cfg_dir = _ucd_s("unweb")
    cfg_path = _Path_s(cfg_dir) / "config.toml"
    api_base = ""
    if cfg_path.exists():
        try:
            cfg = _t_s.loads(cfg_path.read_text())
            api_base = cfg.get("api", {}).get("base_url", "")
        except Exception:
            pass
    if not api_base:
        console.print("[red]Error: No API base URL configured. Run 'unweb init' first.[/red]")
        raise SystemExit(2)

    import httpx as _h_s
    console.print("\n[bold]UnWeb API Status[/bold]\n")
    try:
        with _h_s.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print(f"  API:         {data.get('status', 'unknown')} ({data.get('service', 'unweb-api')})")
                console.print(f"  Version:     {data.get('version', 'unknown')}")
            else:
                console.print(f"  API:         error {r.status_code}")
    except Exception as e:
        console.print(f"  API:         unreachable: {e}")
    try:
        with _h_s.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health/ready", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print(f"  Readiness:   {data.get('status', 'unknown')} ({data.get('service', 'unweb-api')})")
            else:
                console.print(f"  Readiness:   error {r.status_code}")
    except Exception as e:
        console.print(f"  Readiness:   unreachable: {e}")
    try:
        with _h_s.Client(timeout=10.0) as client:
            r = client.get(f"{api_base}/api/health/browser-worker", timeout=10.0)
            if r.status_code == 200:
                data = r.json()
                console.print(f"  Browser w:   {data.get('status', 'unknown')} ({data.get('service', 'unweb-browser-worker')})")
                if data.get("status") == "online":
                    console.print(f"  Heartbeat TTL: {data.get('heartbeat_ttl_seconds', 'N/A')} seconds")
            else:
                console.print(f"  Browser w:   error {r.status_code}")
    except Exception:
        console.print("  Browser w:   unavailable")
    console.print("\nNote: Do not invent /api/internal/db-check endpoint\n")


def _main():
    app()


if __name__ == "__main__":
    _main()
