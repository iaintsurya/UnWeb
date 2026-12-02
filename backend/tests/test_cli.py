"""CLI regression tests for the UnWeb security assessment platform.

The tests exercise the real Typer application in-process so they do not
depend on an installed console script, and use a temporary configuration
directory so they never touch the developer's real configuration.
"""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from app.cli import __version__
from app.cli import archive as archive_module
from app.cli import config as config_module
from app.cli import sarif as sarif_module
from app.cli import severity as severity_module
from app.cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    """Point the CLI at a temporary configuration file for every test."""
    config_file = tmp_path / "config.toml"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("UNWEB_API_BASE_URL", raising=False)
    monkeypatch.setattr(config_module, "config_path", lambda: config_file)
    yield config_file


class TestCommandStructure:
    """The CLI exposes the required nested command hierarchy."""

    def test_root_help_lists_groups(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0, result.output
        for group in ("config", "api", "repo", "worker", "targets"):
            assert group in result.output, f"Expected '{group}' in root help"

    def test_root_help_lists_top_level_commands(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        for command in ("init", "doctor", "scan"):
            assert command in result.output

    def test_version_flag(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_config_group_has_expected_commands(self):
        result = runner.invoke(app, ["config", "--help"])
        assert result.exit_code == 0
        for command in ("show", "get", "set", "validate"):
            assert command in result.output

    def test_api_group_has_expected_commands(self):
        result = runner.invoke(app, ["api", "--help"])
        assert result.exit_code == 0
        assert "health" in result.output
        assert "status" in result.output

    def test_repo_group_has_scan(self):
        result = runner.invoke(app, ["repo", "--help"])
        assert result.exit_code == 0
        assert "scan" in result.output

    def test_worker_group_has_status(self):
        result = runner.invoke(app, ["worker", "--help"])
        assert result.exit_code == 0
        assert "status" in result.output

    def test_targets_group_has_expected_commands(self):
        result = runner.invoke(app, ["targets", "--help"])
        assert result.exit_code == 0
        for command in ("list", "challenge", "verify", "revoke"):
            assert command in result.output


class TestConfigCommands:
    """Configuration commands read and write the TOML configuration file."""

    def test_init_creates_config_file(self, isolated_config):
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 0, result.output
        assert isolated_config.exists()
        assert 'api.base_url = "http://127.0.0.1:8000"' in isolated_config.read_text()

    def test_init_is_idempotent(self, isolated_config):
        runner.invoke(app, ["init"])
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 0
        assert "already exists" in result.output

    def test_config_set_and_get_roundtrip(self, isolated_config):
        assert runner.invoke(app, ["config", "set", "api.base_url", "http://127.0.0.1:9000"]).exit_code == 0
        result = runner.invoke(app, ["config", "get", "api.base_url"])
        assert result.exit_code == 0
        assert "http://127.0.0.1:9000" in result.output

    def test_config_set_rejects_unknown_key(self, isolated_config):
        result = runner.invoke(app, ["config", "set", "api.secret", "value"])
        assert result.exit_code == 2
        assert "Unknown configuration key" in result.output

    def test_config_set_rejects_invalid_url(self, isolated_config):
        result = runner.invoke(app, ["config", "set", "api.base_url", "not-a-url"])
        assert result.exit_code == 2

    def test_config_set_preserves_other_values(self, isolated_config):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8000"\n')
        runner.invoke(app, ["config", "set", "api.base_url", "http://127.0.0.1:9001"])
        assert "http://127.0.0.1:9001" in isolated_config.read_text()

    def test_config_get_missing_key_fails(self, isolated_config):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8000"\n')
        result = runner.invoke(app, ["config", "get", "api.does_not_exist"])
        assert result.exit_code == 2

    def test_config_show_reports_missing_file(self, isolated_config):
        result = runner.invoke(app, ["config", "show"])
        assert result.exit_code == 2
        assert "No configuration found" in result.output

    def test_config_validate_reports_missing_file(self, isolated_config):
        result = runner.invoke(app, ["config", "validate"])
        assert result.exit_code == 2

    def test_config_validate_accepts_valid_file(self, isolated_config):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8000"\n')
        result = runner.invoke(app, ["config", "validate"])
        assert result.exit_code == 0, result.output

    def test_config_validate_rejects_malformed_file(self, isolated_config):
        isolated_config.write_text("this is not = = toml\n")
        result = runner.invoke(app, ["config", "validate"])
        assert result.exit_code == 2


class TestConfigurationPrecedence:
    """Environment variables override the file; CLI options override both."""

    def test_default_is_used_without_file_or_environment(self):
        resolved = config_module.load_config()
        assert resolved.api_base_url == config_module.DEFAULT_API_BASE_URL
        assert resolved.source == "default"

    def test_file_is_used_when_present(self, isolated_config):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8100"\n')
        resolved = config_module.load_config()
        assert resolved.api_base_url == "http://127.0.0.1:8100"
        assert resolved.source == "config"

    def test_environment_overrides_file(self, isolated_config, monkeypatch):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8100"\n')
        monkeypatch.setenv("UNWEB_API_BASE_URL", "http://127.0.0.1:8200")
        resolved = config_module.load_config()
        assert resolved.api_base_url == "http://127.0.0.1:8200"
        assert resolved.source == "environment"

    def test_option_overrides_environment(self, isolated_config, monkeypatch):
        isolated_config.write_text('api.base_url = "http://127.0.0.1:8100"\n')
        monkeypatch.setenv("UNWEB_API_BASE_URL", "http://127.0.0.1:8200")
        resolved = config_module.load_config(base_url="http://127.0.0.1:8300")
        assert resolved.api_base_url == "http://127.0.0.1:8300"
        assert resolved.source == "option"

    def test_environment_never_persists_to_the_file(self, isolated_config, monkeypatch):
        monkeypatch.setenv("UNWEB_API_BASE_URL", "http://127.0.0.1:8200")
        config_module.load_config()
        assert not isolated_config.exists()

    def test_auth_proxy_secret_is_not_a_supported_key(self):
        assert "auth.proxy_secret" not in config_module.SUPPORTED_KEYS
        for key in config_module.SUPPORTED_KEYS:
            assert "secret" not in key.lower()


class TestSeverityThresholds:
    """Severity thresholds behave exactly as documented."""

    @pytest.mark.parametrize(
        ("severity", "threshold", "expected"),
        [
            ("critical", "critical", True),
            ("high", "critical", False),
            ("critical", "high", True),
            ("high", "high", True),
            ("medium", "high", False),
            ("critical", "medium", True),
            ("high", "medium", True),
            ("medium", "medium", True),
            ("low", "medium", False),
            ("critical", "low", True),
            ("high", "low", True),
            ("medium", "low", True),
            ("low", "low", True),
            ("info", "low", False),
            ("critical", "info", True),
            ("high", "info", True),
            ("medium", "info", True),
            ("low", "info", True),
            ("info", "info", True),
        ],
    )
    def test_threshold_matrix(self, severity, threshold, expected):
        assert severity_module.meets_threshold(severity, threshold) is expected

    def test_unknown_threshold_is_rejected(self):
        with pytest.raises(severity_module.SeverityError):
            severity_module.validate_threshold("catastrophic")

    def test_unknown_severity_is_treated_as_info(self):
        assert severity_module.severity_rank("bogus") == 0

    def test_severity_counts_include_every_key(self):
        counts = severity_module.severity_counts([{"severity": "high"}, {"severity": "high"}, {}])
        assert counts["high"] == 2
        assert counts["info"] == 1
        assert set(counts) == set(severity_module.SUPPORTED_SEVERITIES)


class TestSarifOutput:
    """SARIF 2.1.0 documents are structurally valid."""

    def test_sarif_has_required_envelope(self):
        document = sarif_module.generate_sarif([], "repo")
        assert document["version"] == "2.1.0"
        assert document["$schema"].endswith("sarif-schema-2.1.0.json")
        assert len(document["runs"]) == 1

    def test_line_is_not_used_as_column(self):
        document = sarif_module.generate_sarif([{"id": "x", "title": "T", "severity": "high", "path": "a.py", "line": 42}], "repo")
        region = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["region"]
        assert region["startLine"] == 42
        assert region["startColumn"] != 42
        assert region["startColumn"] == 1

    def test_real_column_is_preserved(self):
        document = sarif_module.generate_sarif([{"id": "x", "title": "T", "severity": "low", "path": "a.py", "line": 4, "column": 9}], "repo")
        region = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["region"]
        assert region["startColumn"] == 9

    def test_severity_maps_to_level(self):
        document = sarif_module.generate_sarif([{"id": "x", "title": "T", "severity": "critical"}], "repo")
        assert document["runs"][0]["results"][0]["level"] == "error"

    def test_rules_are_deduplicated(self):
        findings = [
            {"id": "same", "title": "One", "severity": "high"},
            {"id": "same", "title": "Two", "severity": "low"},
        ]
        document = sarif_module.generate_sarif(findings, "repo")
        rules = document["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1
        assert len(document["runs"][0]["results"]) == 2

    def test_render_is_valid_json(self):
        rendered = sarif_module.render_sarif([{"id": "x", "title": "T", "severity": "info"}], "repo")
        assert json.loads(rendered)["version"] == "2.1.0"


class TestArchiveSafety:
    """Archives are validated before they are uploaded."""

    def test_valid_archive_is_accepted(self, tmp_path):
        archive_path = tmp_path / "ok.zip"
        with zipfile.ZipFile(archive_path, "w") as handle:
            handle.writestr("app.py", "print('hi')\n")
        summary = archive_module.validate_zip_archive(archive_path)
        assert summary.file_count == 1
        assert summary.size_bytes > 0

    def test_malformed_archive_is_rejected(self, tmp_path):
        broken = tmp_path / "broken.zip"
        broken.write_bytes(b"this is definitely not a zip file")
        with pytest.raises(archive_module.ArchiveError):
            archive_module.validate_zip_archive(broken)

    def test_empty_archive_is_rejected(self, tmp_path):
        empty = tmp_path / "empty.zip"
        with zipfile.ZipFile(empty, "w"):
            pass
        with pytest.raises(archive_module.ArchiveError):
            archive_module.validate_zip_archive(empty)

    def test_path_traversal_entry_is_rejected(self, tmp_path):
        evil = tmp_path / "evil.zip"
        with zipfile.ZipFile(evil, "w") as handle:
            handle.writestr("../../etc/passwd", "root")
        with pytest.raises(archive_module.ArchiveError):
            archive_module.validate_zip_archive(evil)

    def test_absolute_path_entry_is_rejected(self, tmp_path):
        evil = tmp_path / "absolute.zip"
        with zipfile.ZipFile(evil, "w") as handle:
            handle.writestr("/etc/passwd", "root")
        with pytest.raises(archive_module.ArchiveError):
            archive_module.validate_zip_archive(evil)

    def test_symlink_entry_is_rejected(self, tmp_path):
        evil = tmp_path / "symlink.zip"
        with zipfile.ZipFile(evil, "w") as handle:
            info = zipfile.ZipInfo("link")
            info.external_attr = (0o120777 << 16)
            handle.writestr(info, "/etc/passwd")
        with pytest.raises(archive_module.ArchiveError):
            archive_module.validate_zip_archive(evil)


class TestArchiveCreation:
    """Directory archiving respects exclusions and bounds."""

    def test_directory_is_archived(self, tmp_path):
        source = tmp_path / "project"
        (source / "src").mkdir(parents=True)
        (source / "src" / "main.py").write_text("print('hello')\n")
        (source / "README.md").write_text("# readme\n")
        destination = tmp_path / "out.zip"
        summary = archive_module.create_archive(source, destination)
        assert summary.file_count == 2
        with zipfile.ZipFile(destination) as handle:
            names = set(handle.namelist())
        assert "src/main.py" in names
        assert "README.md" in names

    def test_noise_directories_are_excluded(self, tmp_path):
        source = tmp_path / "project"
        (source / ".git").mkdir(parents=True)
        (source / "node_modules").mkdir(parents=True)
        (source / ".git" / "config").write_text("x")
        (source / "node_modules" / "dep.js").write_text("x")
        (source / "keep.py").write_text("x")
        destination = tmp_path / "out.zip"
        archive_module.create_archive(source, destination)
        with zipfile.ZipFile(destination) as handle:
            names = set(handle.namelist())
        assert names == {"keep.py"}

    def test_symlinks_are_not_followed(self, tmp_path):
        source = tmp_path / "project"
        source.mkdir()
        outside = tmp_path / "secret.txt"
        outside.write_text("secret")
        (source / "keep.py").write_text("x")
        os.symlink(outside, source / "link.txt")
        destination = tmp_path / "out.zip"
        archive_module.create_archive(source, destination)
        with zipfile.ZipFile(destination) as handle:
            names = set(handle.namelist())
        assert "link.txt" not in names
        assert "keep.py" in names

    def test_empty_directory_is_rejected(self, tmp_path):
        source = tmp_path / "empty"
        source.mkdir()
        with pytest.raises(archive_module.ArchiveError):
            archive_module.create_archive(source, tmp_path / "out.zip")


class TestAuthorisationGates:
    """Scans require an explicit authorisation acknowledgement."""

    def test_website_scan_requires_acknowledgement(self):
        result = runner.invoke(app, ["scan", "https://example.com"])
        assert result.exit_code == 2
        assert "authorisation required" in result.output.lower()

    def test_website_scan_command_registers_opt_in_active_checks(self):
        from typer.main import get_command

        command = get_command(app)
        scan_command = command.commands["scan"]
        assert any("--active-checks" in parameter.opts for parameter in scan_command.params)

    def test_repository_scan_requires_acknowledgement(self, tmp_path):
        source = tmp_path / "project"
        source.mkdir()
        (source / "a.py").write_text("x")
        result = runner.invoke(app, ["repo", "scan", str(source)])
        assert result.exit_code == 2
        assert "authorisation required" in result.output.lower()

    def test_repository_scan_rejects_unknown_format(self, tmp_path):
        source = tmp_path / "project"
        source.mkdir()
        result = runner.invoke(app, ["repo", "scan", str(source), "--format", "xml", "--confirm-authorized"])
        assert result.exit_code == 2

    def test_repository_scan_rejects_unknown_threshold(self, tmp_path):
        source = tmp_path / "project"
        source.mkdir()
        result = runner.invoke(app, ["repo", "scan", str(source), "--fail-on", "apocalyptic", "--confirm-authorized"])
        assert result.exit_code == 2

    def test_repository_scan_rejects_missing_path(self):
        result = runner.invoke(app, ["repo", "scan", "/definitely/not/here", "--confirm-authorized"])
        assert result.exit_code == 2


class TestPackaging:
    """The console script and package discovery are wired correctly."""

    def test_console_script_target_is_importable(self):
        from app.cli.main import app as console_app

        assert console_app is app

    def test_package_data_includes_command_subpackage(self):
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        text = pyproject.read_text()
        assert "app*" in text, "setuptools packages.find must include app subpackages"

    def test_version_is_exposed(self):
        assert __version__ == "0.2.0"
