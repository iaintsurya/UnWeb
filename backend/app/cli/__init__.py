"""UnWeb CLI — Authorised web application security assessment command-line tool.

Built on top of the existing UnWeb FastAPI backend. All scanning, analysis, and
persistence is delegated to the backend through its public API endpoints.

Usage:
    unweb --help
    unweb --version
    unweb init
    unweb doctor
    unweb config show
    unweb config get api.base_url
    unweb config set api.base_url http://127.0.0.1:8000
    unweb repo scan ./my-project
    unweb repo scan ./my-project --format json
    unweb repo scan ./my-project --format sarif
    unweb repo scan ./my-project.zip --archive
    unweb repo scan ./my-project --fail-on high
    unweb scan https://example.com
    unweb worker status
    unweb api health
    unweb api status
"""

from typing import get_type_hints

import rich.console
import rich.table
import rich.box
from typer import Typer, Context, Option, Argument

# Import Rich console for professional terminal output
console = rich.console.Console(force_terminal=True, width=120)

# Application version
__version__ = "0.2.0"

# Typer application
app = Typer(
    name="unweb",
    help="Authorised web application security assessment and vulnerability validation platform.",
    add_completion=False,
)


def get_api_base(ctx: Context) -> str:
    """Get the API base URL from config or environment."""
    import os
    base = os.environ.get("UNWEB_API_BASE_URL")
    if base:
        return base.rstrip("/")
    # TODO: Read from config file
    return "http://127.0.0.1:8000"


def api_get(path: str, params: dict | None = None) -> dict:
    """Make a GET request to the UnWeb API."""
    import httpx
    base = get_api_base()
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
                console.print(
                    f"[yellow]Service unavailable: {response.json().get('detail', {}).get('message', '')}[/yellow]"
                )
                raise SystemExit(5)
            else:
                console.print(
                    f"[red]API error {response.status_code}: {response.text}[/red]"
                )
                raise SystemExit(response.status_code)
    except httpx.ConnectError:
        console.print(
            f"[red]Could not connect to API at {base}. Is the backend running?[/red]"
        )
        raise SystemExit(6)
    except httpx.TimeoutException:
        console.print("[red]API request timed out.[/red]")
        raise SystemExit(6)


def api_post(path: str, json: dict | None = None) -> dict:
    """Make a POST request to the UnWeb API."""
    import httpx
    base = get_api_base()
    url = f"{base}/api{path}"
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(url, json=json, timeout=30.0)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 401:
                console.print("[red]Authentication required.[/red]")
                raise SystemExit(4)
            else:
                console.print(
                    f"[red]API error {response.status_code}: {response.text}[/red]"
                )
                raise SystemExit(response.status_code)
    except httpx.ConnectError:
        console.print(
            f"[red]Could not connect to API at {base}. Is the backend running?[/red]"
        )
        raise SystemExit(6)


# ──────────────────────────────────────────────
# Commands
# ──────────────────────────────────────────────


@app.command(short_help="Show version.")
def version():
    """Show the UnWeb CLI version."""
    console.print(f"[bold]unweb[/bold] version [green]{__version__}[/green]")


@app.command()
def init():
    """Initialise UnWeb CLI configuration.

    Detects OS and Python version, creates a user-level configuration directory,
    generates default configuration, and explains next steps.
    """
    import os
    import sys
    from pathlib import Path

    # Detect OS
    import platform
    os_name = platform.system()
    os_release = platform.release()

    # Detect Python version
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    # Create configuration directory
    from platformdirs import user_config_dir
    config_dir = user_config_dir("unweb")
    Path(config_dir).mkdir(parents=True, exist_ok=True)

    # Generate default configuration TOML
    config_toml = f"""# UnWeb CLI Configuration
# {py_version} on {os_name} {os_release}

# API base URL (change this to point at your UnWeb backend)
api.base_url = "http://127.0.0.1:8000"

# Optional: Override the default database path
# db.path = "{config_dir}/unweb.sqlite3"

# Optional: Rate limit overrides
# scan_rate_limit = "10/minute"
# repository_rate_limit = "5/minute"
"""

    config_path = Path(config_dir) / "config.toml"
    if not config_path.exists():
        config_path.write_text(config_toml)
        console.print(
            f"[green]Configuration initialized at: {config_path}[/green]"
        )
    else:
        console.print(
            f"[yellow]Configuration already exists at: {config_path}[/yellow]"
        )

    # Display summary
    console.print("\n[bold]UNWEB CLI INITIALIZATION COMPLETE[/bold]\n")
    console.print(f"  Python version:   {py_version}")
    console.print(f"  Operating system: {os_name} {os_release}")
    console.print(f"  Config directory: {config_dir}")
    console.print(f"  API base URL:     {config_toml.split('=')[1].strip().split(chr(10))[0]}")
    console.print()
    console.print("  Next steps:")
    console.print("    1. Ensure your UnWeb backend is running")
    console.print("    2. Run:  unweb doctor")
    console.print("    3. Run:  unweb repo scan ./your-project")
    console.print("    4. Run:  unweb scan https://example.com")
    console.print()


@app.command()
def doctor():
    """Run diagnostics on the UnWeb CLI and connected backend.

    Checks Python version, operating system, CLI installation,
    configuration validity, API connectivity, and dependency status.
    """
    import json
    import sys
    from pathlib import Path

    from platformdirs import user_config_dir

    console.print("\n[bold]UNWEB DOCTOR[/bold]\n")

    checks = []

    # 1. Python version
    import platform
    py_version = f"{__import__('sys').version_info.major}.{__import__('sys').version_info.minor}"
    checks.append(("Python version", py_version, True))

    # 2. CLI installation
    from importlib import metadata
    try:
        version = metadata.version("unweb")
        checks.append(("CLI installation", f"unweb {version}", True))
    except Exception:
        checks.append(("CLI installation", "unweb not installed via pip", False))

    # 3. Configuration
    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"
    has_config = config_path.exists()
    checks.append(("Configuration file", "present" if has_config else "missing", has_config))

    # 4. API URL validity
    api_base = ""
    if has_config:
        try:
            import tomllib
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
        except Exception:
            api_base = ""
    checks.append(("API base URL", api_base or "(not set)", bool(api_base)))

    # 5. Backend connectivity
    import httpx
    if api_base:
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(f"{api_base}/api/health", timeout=5.0)
                if resp.status_code == 200:
                    checks.append(("Backend API", "available", True))
                else:
                    checks.append(("Backend API", f"error {resp.status_code}", False))
        except Exception as e:
            checks.append(("Backend API", f"unreachable: {e}", False))
    else:
        checks.append(("Backend API", "skipped (no URL configured)", True))

    # 6. API health
    if api_base:
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(f"{api_base}/api/health/ready", timeout=5.0)
                if resp.status_code == 200:
                    checks.append(("API readiness", "ready", True))
                else:
                    checks.append(("API readiness", f"error {resp.status_code}", False))
        except Exception as e:
            checks.append(("API readiness", f"unreachable: {e}", False))
    else:
        checks.append(("API readiness", "skipped (no URL configured)", True))

    # 7. Database
    from pathlib import Path
    db_path = Path(__file__).parent.parent.parent / "data" / "unweb.sqlite3"
    if db_path.exists():
        checks.append(("Database", str(db_path), True))
    else:
        checks.append(("Database", "not found", False))

    # 8. Node.js / frontend
    try:
        import subprocess
        result = subprocess.run(
            ["node", "--version"], capture_output=True, text=True, timeout=5
        )
        checks.append(("Node.js", result.stdout.strip(), True))
    except Exception:
        checks.append(("Node.js", "not available", False))

    # 9. Docker
    try:
        result = subprocess.run(
            ["docker", "--version"], capture_output=True, text=True, timeout=5
        )
        checks.append(("Docker", result.stdout.strip(), True))
    except Exception:
        checks.append(("Docker", "not available", False))

    # Print results
    all_ok = True
    for name, result, ok in checks:
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"
        if not ok:
            all_ok = False
        console.print(f"  {status}  {name}: {result}")

    # 10. Summary
    console.print()
    ok_count = sum(1 for _, _, ok in checks if ok)
    total = len(checks)
    console.print(
        f"[{'green' if all_ok else 'red'}]({ok_count}/{total} checks passed)[/{'green' if all_ok else 'red'}]"
    )

    if not all_ok:
        console.print(
            "\nRun 'unweb init' to configure, then 'unweb doctor --verbose' for more detail."
        )
        raise SystemExit(1)

    console.print("\n[green]All checks passed.[/green]\n")


@app.command()
def config_show():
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

    config_text = config_path.read_text()
    try:
        config = tomllib.loads(config_text)
    except Exception:
        console.print("[red]Failed to parse configuration file.[/red]")
        raise SystemExit(2)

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
def config_set(
    key_path: str = Argument(..., help="Configuration key path (e.g. 'api.base_url')."),
    value: str = Argument(..., help="Configuration value."),
):
    """Set a configuration value.

    Example:
        unweb config set api.base_url http://127.0.0.1:8000
    """
    from pathlib import Path
    from platformdirs import user_config_dir

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"

    # Ensure config directory exists
    config_path.parent.mkdir(parents=True, exist_ok=True)

    # Read existing config or create new
    if config_path.exists():
        config_text = config_path.read_text()
        try:
            import tomllib
            config = tomllib.loads(config_text)
        except Exception:
            config = {}
    else:
        config = {}

    # Set the value by navigating nested dict
    parts = key_path.split(".")
    d = config
    for part in parts[:-1]:
        if part not in d:
            d[part] = {}
        d = d[part]
    d[parts[-1]] = value

    # Write back as TOML
    def toml_serialize(obj, indent=0):
        lines = []
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(val, str):
                    lines.append(f'{" " * indent}{key} = "{val}"')
                elif isinstance(val, dict):
                    lines.append(f'{" " * indent}[{key}]')
                    lines.append(toml_serialize(val, indent + 2))
                elif isinstance(val, list):
                    lines.append(f'{" " * indent}[{key}]')
                    for item in val:
                        if isinstance(item, str):
                            lines.append(f'{" " * (indent + 2)}{item}')
                else:
                    lines.append(f'{" " * indent}{key} = {val}')
        return "\n".join(lines)

    config_path.write_text(toml_serialize(config))
    console.print(
        f"[green]Configuration updated:[/green] {key_path} = \"{value}\""
    )


@app.command()
def config_get(
    key_path: str = Argument(..., help="Configuration key path (e.g. 'api.base_url')."),
):
    """Get a configuration value.

    Example:
        unweb config get api.base_url
    """
    from pathlib import Path
    from platformdirs import user_config_dir

    import tomllib

    config_dir = user_config_dir("unweb")
    config_path = Path(config_dir) / "config.toml"

    if not config_path.exists():
        console.print("[yellow]No configuration found.[/yellow]")
        console.print("Run 'unweb init' to initialise configuration.")
        raise SystemExit(2)

    config_text = config_path.read_text()
    config = tomllib.loads(config_text)

    parts = key_path.split(".")
    d = config
    for part in parts:
        if isinstance(d, dict) and part in d:
            d = d[part]
        else:
            console.print(f"[red]Configuration key '{key_path}' not found.[/red]")
            raise SystemExit(2)

    if isinstance(d, str):
        console.print(d)
    elif isinstance(d, dict):
        import json

        console.print(json.dumps(d, indent=2))
    else:
        console.print(d)


@app.command()
def repo_scan(
    path: str = Argument(..., help="Path to a local repository checkout."),
    archive: bool = Option(
        False,
        help="Treat input as a bounded ZIP archive.",
    ),
    format: str = Option(
        "table",
        help="Output format: table, json, or sarif.",
    ),
    max_files: int = Option(
        100,
        help="Maximum number of files to scan (must be positive).",
    ),
    max_total_bytes: int = Option(
        1_000_000,
        help="Maximum total bytes to scan (must be positive).",
    ),
    max_file_bytes: int = Option(
        100_000,
        help="Maximum bytes per file (must be positive).",
    ),
    fail_on: str | None = Option(
        None,
        help="Fail if any finding meets or exceeds this severity (info, low, medium, high).",
    ),
    exclude: str | None = Option(
        None,
        help="Comma-separated list of directory names to exclude (e.g. node_modules,.venv).",
    ),
):
    """Analyse a local repository checkout for security findings.

    Reuses the existing UnWeb repository-analysis engine with strict
    file and byte budgets, symlink restrictions, and finding limits.
    """
    import json
    import sys
    from pathlib import Path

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

    repo_path = Path(path).expanduser().resolve()

    # Validate repository root
    if not repo_path.exists():
        console.print(f"[red]Error: Path does not exist: {path}[/red]")
        raise SystemExit(2)
    if not repo_path.is_dir():
        console.print("[red]Error: Path must be a directory.[/red]")
        raise SystemExit(2)

    # Check for symlink at root
    if repo_path.is_symlink():
        console.print(
            "[red]Error: Repository root must not be a symbolic link.[/red]"
        )
        raise SystemExit(2)

    # Run repository analysis using the existing backend engine
    # We'll use the HTTP API since we can't import the backend directly
    # in the CLI process without causing import conflicts

    api_base = ""
    try:
        from pathlib import Path as P
        from platformdirs import user_config_dir
        import tomllib

        config_dir = user_config_dir("unweb")
        config_path = P(config_dir) / "config.toml"
        if config_path.exists():
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
    except Exception:
        pass

    if not api_base:
        console.print(
            "[red]Error: No API base URL configured. Run 'unweb init' first.[/red]"
        )
        raise SystemExit(2)

    # Submit scan request to the API
    import httpx

    payload = {
        "repository": str(repo_path),
        "max_files": max_files,
        "max_total_bytes": max_total_bytes,
        "max_file_bytes": max_file_bytes,
        "archive": archive,
    }

    if fail_on:
        payload["fail_on"] = fail_on

    if exclude:
        payload["exclude"] = exclude.split(",")

    try:
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(
                f"{api_base}/api/repository-scans",
                json=payload,
                timeout=120.0,
            )
    except Exception as e:
        console.print(f"[red]Error connecting to API: {e}[/red]")
        raise SystemExit(4)

    if resp.status_code == 200:
        result = resp.json()
    elif resp.status_code == 401:
        console.print("[red]Authentication required.[/red]")
        raise SystemExit(4)
    elif resp.status_code == 403:
        console.print(
            f"[red]Repository authorisation required.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    elif resp.status_code == 413:
        console.print(
            f"[red]Repository archive too large.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    elif resp.status_code == 429:
        console.print(
            f"[red]Rate limited.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    else:
        console.print(
            f"[red]API error {resp.status_code}: {resp.text}[/red]"
        )
        raise SystemExit(resp.status_code)

    # Process and display results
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

    # Display results based on format
    if format == "json":
        # Output just the JSON report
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
        # Send to stdout, logs to stderr
        import sys
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
        # Exit code: 0 if no findings met threshold, 5 if findings met threshold
        critical_or_above = sum(
            severity_counts.get(s, 0) for s in ["critical", "high", "medium"]
        )
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        else:
            raise SystemExit(0)
    elif format == "sarif":
        # Generate SARIF 2.1.0 output
        sarif = generate_sarif(findings, repository)
        import sys
        sys.stdout.write(sarif)
        sys.stdout.write("\n")
        critical_or_above = sum(
            severity_counts.get(s, 0) for s in ["critical", "high", "medium"]
        )
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        else:
            raise SystemExit(0)
    else:
        # Table format - default
        display_table(findings, severity_counts, repository, files_scanned, bytes_scanned, skipped_files, truncated)
        console.print()

        # Exit code logic
        critical_or_above = sum(
            severity_counts.get(s, 0) for s in ["critical", "high", "medium"]
        )
        if fail_on and critical_or_above > 0:
            raise SystemExit(5)
        else:
            raise SystemExit(0)


def generate_sarif(findings: list, repository: str) -> str:
    """Generate SARIF 2.1.0 output from findings."""
    import json

    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "unweb",
                        "informationUri": "https://github.com/iaintsurya/UnWeb",
                    }
                },
                "results": [],
            }
        ],
    }

    for finding in findings:
        result = {
            "level": finding.get("severity", "info"),
            "message": {"text": finding.get("title", "Unnamed finding")},
            "locations": [
                {
                    "physical": {
                        "artifactLocation": {
                            "uri": finding.get("path", "unknown"),
                            "region": {
                                "startColumn": finding.get("line", 1),
                                "startLine": finding.get("line", 1),
                            },
                        }
                    }
                }
            ],
        }

        # Add description if available
        if finding.get("description"):
            result["message"]["text"] = f"{finding.get('title', '')}: {finding.get('description')}"

        # Add unique rule ID
        result["ruleId"] = finding.get("id", "unweb-finding")

        sarif["runs"][0]["results"].append(result)

    return json.dumps(sarif, indent=2)


def display_table(
    findings,
    severity_counts,
    repository,
    files_scanned,
    bytes_scanned,
    skipped_files,
    truncated,
):
    """Display findings in a Rich table."""
    table = rich.table.Table(
        title=f"UnWeb Repository Analysis: {repository}",
        box=rich.box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
    )

    # Add columns
    table.add_column("ID", style="cyan", width=8)
    table.add_column("Title", style="white", min_width=40)
    table.add_column("Severity", justify="center", width=12)
    table.add_column("Confidence", justify="center", width=12)
    table.add_column("Path", style="blue", min_width=20)
    table.add_column("Line", justify="right", width=8)

    # Add rows for each finding
    for i, finding in enumerate(findings[:50]):  # Show first 50
        severity = finding.get("severity", "info")
        # Color the severity
        sev_color = {
            "critical": "red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
            "info": "blue",
        }.get(severity, "white")

        title = finding.get("title", "Unnamed finding")[:50]
        path = finding.get("path", "unknown")[:30]
        line = str(finding.get("line", "N/A"))

        table.add_row(
            str(i + 1),
            title,
            f"[{sev_color}]{severity}[/{sev_color}]",
            finding.get("confidence", "medium")[:10],
            path,
            line,
        )

    # If truncated, add a note
    if len(findings) > 50:
        note_msg = "... showing first 50 of " + str(len(findings)) + " findings"
        table.add_row("", "", "", "", note_msg, "")

    # Summary row
    table.add_row(
        "",
        "",
        f"[{severity_counts.get('critical', 0) or 'green'}{severity_counts.get('critical', 0)}[/{severity_counts.get('critical', 0) or 'green'}]",
        f"[{severity_counts.get('high', 0) or 'red'}{severity_counts.get('high', 0)}[/{severity_counts.get('high', 0) or 'red'}]",
        f"[{severity_counts.get('medium', 0) or 'yellow'}{severity_counts.get('medium', 0)}[/{severity_counts.get('medium', 0) or 'yellow'}]",
        f"total: {sum(severity_counts.values())} findings",
    )

    console.print(table)

    # Additional stats
    console.print(
        f"\n[dim]Files scanned: {files_scanned} | Bytes: {bytes_scanned:,} | "
        f"Skipped: {skipped_files} | Truncated: {truncated}[/dim]"
    )


@app.command()
def scan(url: str = Argument(..., help="URL to scan.")):
    """Scan a website using the UnWeb API.

    Requires valid target authorisation. For local repository analysis,
    use 'unweb repo scan' instead.
    """
    import json
    import sys

    api_base = ""
    try:
        from pathlib import Path as P
        from platformdirs import user_config_dir
        import tomllib

        config_dir = user_config_dir("unweb")
        config_path = P(config_dir) / "config.toml"
        if config_path.exists():
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
    except Exception:
        pass

    if not api_base:
        console.print(
            "[red]Error: No API base URL configured. Run 'unweb init' first.[/red]"
        )
        raise SystemExit(2)

    # Submit scan request
    import httpx

    payload = {
        "url": url,
        "max_pages": 8,
        "authorised": False,
    }

    try:
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(
                f"{api_base}/api/scans",
                json=payload,
                timeout=120.0,
            )
    except Exception as e:
        console.print(f"[red]Error connecting to API: {e}[/red]")
        raise SystemExit(4)

    if resp.status_code == 200:
        result = resp.json()
    elif resp.status_code == 401:
        console.print("[red]Authentication required.[/red]")
        raise SystemExit(4)
    elif resp.status_code == 403:
        console.print(
            f"[red]Target authorisation required or invalid.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    elif resp.status_code == 400:
        console.print(
            f"[red]Invalid target.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    elif resp.status_code == 429:
        console.print(
            f"[red]Rate limited.[/red]\n{resp.json().get('detail', {})}"
        )
        raise SystemExit(4)
    elif resp.status_code == 504:
        console.print("[red]Scan timed out.[/red]")
        raise SystemExit(5)
    else:
        console.print(
            f"[red]API error {resp.status_code}: {resp.text}[/red]"
        )
        raise SystemExit(resp.status_code)

    # Display results
    findings = result.get("findings", [])
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Count total
    total = sum(severity_counts.values())

    # Display summary
    console.print(f"\n[bold]Scan: {result.get('requested_url', url)}[/bold]")
    console.print(f"  Status: {result.get('status_code', 'N/A')}")
    console.print(f"  Files analysed: {len(result.get('pages', []))}")

    # Table of findings
    if findings:
        table = rich.table.Table(show_header=True, header_style="bold magenta")
        table.add_column("#", style="cyan", width=5)
        table.add_column("Title", style="white", min_width=30)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("Confidence", justify="center", width=12)

        for i, f in enumerate(findings[:20]):
            severity = f.get("severity", "info")
            sev_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "green", "info": "blue"}.get(severity, "white")
            table.add_row(
                str(i + 1),
                f.get("title", "")[:40],
                f"[{sev_color}]{severity}[/{sev_color}]",
                f.get("confidence", "medium")[:10],
            )

        if len(findings) > 20:
            table.add_row("", "", "", f"... +{len(findings) - 20} more")

        console.print(table)
    else:
        console.print("[green]No findings.[/green]")

    # Summary
    console.print(
        f"\n  CRITICAL: {severity_counts['critical']} | "
        f"HIGH: {severity_counts['high']} | "
        f"MEDIUM: {severity_counts['medium']} | "
        f"LOW: {severity_counts['low']} | "
        f"INFO: {severity_counts['info']}"
    )
    console.print(f"  Total: {total} findings\n")

    # Exit code
    if severity_counts["critical"] > 0 or severity_counts["high"] > 0:
        raise SystemExit(5)
    else:
        raise SystemExit(0)


@app.command()
def worker_status():
    """Check the status of the browser-worker component."""
    api_base = ""
    try:
        from pathlib import Path as P
        from platformdirs import user_config_dir
        import tomllib

        config_dir = user_config_dir("unweb")
        config_path = P(config_dir) / "config.toml"
        if config_path.exists():
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
    except Exception:
        pass

    if not api_base:
        console.print(
            "[red]Error: No API base URL configured. Run 'unweb init' first.[/red]"
        )
        raise SystemExit(2)

    # Check browser-worker health endpoint
    try:
        import httpx
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health/browser-worker", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print("\n[bold]Browser Worker Status[/bold]")
                console.print(f"  Status:   {data.get('status', 'unknown')}")
                console.print(f"  Service:  {data.get('service', 'unweb-browser-worker')}")
                if data.get("status") == "online":
                    console.print(
                        f"  Heartbeat TTL: {data.get('heartbeat_ttl_seconds', 'N/A')} seconds"
                    )
                elif data.get("status") == "offline":
                    console.print("[red]Browser worker is offline.[/red]")
                elif data.get("status") == "not_configured":
                    console.print(
                        "[yellow]Browser worker not configured (no Redis URL).[/yellow]"
                    )
            else:
                console.print(
                    f"[red]API error {resp.status_code}[/red]"
                )
    except Exception as e:
        console.print(f"[red]Error checking worker status: {e}[/red]")

    # Also check general API health
    try:
        import httpx
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print(f"  API:   {data.get('status', 'unknown')}")
                console.print(f"  Version: {data.get('version', 'unknown')}")
    except Exception:
        pass


@app.command()
def api_health():
    """Check the health of the UnWeb API."""
    api_base = ""
    try:
        from pathlib import Path as P
        from platformdirs import user_config_dir
        import tomllib

        config_dir = user_config_dir("unweb")
        config_path = P(config_dir) / "config.toml"
        if config_path.exists():
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
    except Exception:
        pass

    if not api_base:
        console.print(
            "[red]Error: No API base URL configured. Run 'unweb init' first.[/red]"
        )
        raise SystemExit(2)

    try:
        import httpx
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print("\n[bold]API Health[/bold]")
                console.print(f"  Status:     {data.get('status', 'unknown')}")
                console.print(f"  Version:    {data.get('version', 'unknown')}")
            else:
                console.print(
                    f"[red]API error {resp.status_code}[/red]"
                )
    except Exception as e:
        console.print(f"[red]Error checking API health: {e}[/red]")


@app.command()
def api_status():
    """Check the full status of the UnWeb API including dependencies."""
    api_base = ""
    try:
        from pathlib import Path as P
        from platformdirs import user_config_dir
        import tomllib

        config_dir = user_config_dir("unweb")
        config_path = P(config_dir) / "config.toml"
        if config_path.exists():
            config_text = config_path.read_text()
            config = tomllib.loads(config_text)
            api_base = config.get("api", {}).get("base_url", "")
    except Exception:
        pass

    if not api_base:
        console.print(
            "[red]Error: No API base URL configured. Run 'unweb init' first.[/red]"
        )
        raise SystemExit(2)

    import httpx

    console.print("\n[bold]UnWeb API Status[/bold]\n")

    # API health
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print(f"  API:         {data.get('status', 'unknown')} ({data.get('service', 'unweb-api')})")
                console.print(f"  Version:     {data.get('version', 'unknown')}")
            else:
                console.print(f"  API:         error {resp.status_code}")
    except Exception as e:
        console.print(f"  API:         unreachable: {e}")

    # Readiness
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health/ready", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print(f"  Readiness:   {data.get('status', 'unknown')} ({data.get('service', 'unweb-api')})")
            else:
                console.print(f"  Readiness:   error {resp.status_code}")
    except Exception as e:
        console.print(f"  Readiness:   unreachable: {e}")

    # Browser worker health
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/health/browser-worker", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                console.print(f"  Browser w:   {data.get('status', 'unknown')} ({data.get('service', 'unweb-browser-worker')})")
                if data.get("status") == "online":
                    console.print(f"  Heartbeat TTL: {data.get('heartbeat_ttl_seconds', 'N/A')} seconds")
            else:
                console.print(f"  Browser w:   error {resp.status_code}")
    except Exception:
        console.print(f"  Browser w:   unavailable")

    # Database check
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{api_base}/api/internal/db-check", timeout=5.0)
            # This may not exist, handle gracefully
    except Exception:
        pass  # Database check may not be exposed via API


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────


def main():
    """Entry point for the unweb CLI."""
    app()


if __name__ == "__main__":
    main()