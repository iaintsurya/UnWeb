"""Configuration loading and persistence for the UnWeb CLI.

Precedence is: CLI options > environment variables > configuration file > defaults.

The configuration file is a small TOML document stored under the platform
configuration directory.  Only non-sensitive values are supported; the
authentication proxy secret is deliberately never read from or written to the
CLI configuration because the CLI never needs to impersonate the identity
gateway.
"""

from __future__ import annotations

import os
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from platformdirs import user_config_dir

DEFAULT_API_BASE_URL = "http://127.0.0.1:8000"
API_BASE_URL_ENV = "UNWEB_API_BASE_URL"

#: Configuration keys the CLI understands.  The value is the default.
SUPPORTED_KEYS: dict[str, str] = {
    "api.base_url": DEFAULT_API_BASE_URL,
}


class ConfigError(RuntimeError):
    """Raised when the CLI configuration cannot be read or written."""


@dataclass
class CliConfig:
    """Resolved CLI configuration values."""

    api_base_url: str = DEFAULT_API_BASE_URL
    source: str = "default"
    values: dict[str, str] = field(default_factory=dict)

    @property
    def config_path(self) -> Path:
        """Return the path of the configuration file for the current platform."""
        return Path(user_config_dir("unweb")) / "config.toml"


def config_path() -> Path:
    """Return the path of the configuration file for the current platform."""
    return Path(user_config_dir("unweb")) / "config.toml"


def _normalise_base_url(value: str) -> str:
    """Validate and normalise an API base URL."""
    candidate = (value or "").strip().rstrip("/")
    if not candidate:
        raise ConfigError("The API base URL must not be empty.")
    if not candidate.startswith(("http://", "https://")):
        raise ConfigError("The API base URL must start with http:// or https://.")
    if "://" in candidate and candidate.split("://", 1)[1].count("/") > 0:
        raise ConfigError("The API base URL must not contain a path.")
    return candidate


def read_config_file(path: Path | None = None) -> dict[str, Any]:
    """Read the raw TOML configuration file.

    Returns an empty mapping when the file does not exist.  A malformed file
    raises :class:`ConfigError` with an actionable message.
    """
    target = path or config_path()
    if not target.exists():
        return {}
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Could not read the configuration file {target}: {exc}") from exc
    try:
        return tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"The configuration file {target} is not valid TOML: {exc}") from exc


def write_config_file(values: dict[str, str], path: Path | None = None) -> Path:
    """Persist configuration values atomically with owner-only permissions."""
    target = path or config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = _render_toml(values)
    descriptor, temporary = tempfile.mkstemp(dir=str(target.parent), prefix=".unweb-config-", suffix=".toml")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except OSError as exc:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise ConfigError(f"Could not write the configuration file {target}: {exc}") from exc
    return target


def _render_toml(values: dict[str, str]) -> str:
    """Render a flat ``dotted.key = "value"`` mapping as TOML."""
    lines = ["# UnWeb CLI configuration", ""]
    for key in sorted(values):
        lines.append(f'{key} = "{values[key]}"')
    return "\n".join(lines) + "\n"


def load_config(
    base_url: str | None = None,
    path: Path | None = None,
    env: dict[str, str] | None = None,
) -> CliConfig:
    """Resolve the effective configuration.

    ``base_url`` is the CLI option and always wins.  ``UNWEB_API_BASE_URL`` is
    the environment override.  The configuration file is used next, and the
    built-in default is the final fallback.
    """
    environment = os.environ if env is None else env
    raw = read_config_file(path)
    api_section = raw.get("api")
    file_base = ""
    if isinstance(api_section, dict):
        candidate = api_section.get("base_url")
        if isinstance(candidate, str):
            file_base = candidate

    resolved = DEFAULT_API_BASE_URL
    source = "default"
    if file_base.strip():
        resolved = _normalise_base_url(file_base)
        source = "config"
    env_base = (environment.get(API_BASE_URL_ENV) or "").strip()
    if env_base:
        resolved = _normalise_base_url(env_base)
        source = "environment"
    if base_url is not None and str(base_url).strip():
        resolved = _normalise_base_url(base_url)
        source = "option"

    values = {"api.base_url": resolved}
    return CliConfig(api_base_url=resolved, source=source, values=values)


def stored_values(path: Path | None = None) -> dict[str, str]:
    """Return the flattened values currently stored in the configuration file."""
    raw = read_config_file(path)
    flattened: dict[str, str] = {}
    for key in SUPPORTED_KEYS:
        section, _, name = key.partition(".")
        container = raw.get(section)
        if isinstance(container, dict) and isinstance(container.get(name), str):
            flattened[key] = container[name]
    return flattened


def set_value(key: str, value: str, path: Path | None = None) -> Path:
    """Set a single dotted configuration key and persist the file atomically."""
    if key not in SUPPORTED_KEYS:
        supported = ", ".join(sorted(SUPPORTED_KEYS))
        raise ConfigError(f"Unknown configuration key '{key}'. Supported keys: {supported}.")
    if key == "api.base_url":
        value = _normalise_base_url(value)
    target = path or config_path()
    values = stored_values(target)
    values[key] = value
    return write_config_file(values, target)


def get_value(key: str, path: Path | None = None) -> str:
    """Return a single dotted configuration key from the configuration file."""
    if key not in SUPPORTED_KEYS:
        supported = ", ".join(sorted(SUPPORTED_KEYS))
        raise ConfigError(f"Unknown configuration key '{key}'. Supported keys: {supported}.")
    values = stored_values(path)
    if key not in values:
        raise ConfigError(f"Configuration key '{key}' is not set in {path or config_path()}.")
    return values[key]


def validate(path: Path | None = None) -> list[str]:
    """Validate the stored configuration and return a list of problems."""
    problems: list[str] = []
    target = path or config_path()
    if not target.exists():
        return [f"Configuration file {target} does not exist. Run 'unweb init'."]
    try:
        raw = read_config_file(target)
    except ConfigError as exc:
        return [str(exc)]
    api_section = raw.get("api")
    if not isinstance(api_section, dict) or not isinstance(api_section.get("base_url"), str):
        problems.append("Missing 'api.base_url' in the configuration file.")
    else:
        try:
            _normalise_base_url(api_section["base_url"])
        except ConfigError as exc:
            problems.append(str(exc))
    for key, value in raw.items():
        if key in {"api"}:
            continue
        problems.append(f"Unsupported configuration section '{key}'.")
    return problems


def default_config_text() -> str:
    """Return the default configuration file content."""
    return (
        "# UnWeb CLI configuration\n"
        "#\n"
        "# Precedence: CLI options > environment variables > this file > defaults.\n"
        f'api.base_url = "{DEFAULT_API_BASE_URL}"\n'
    )
