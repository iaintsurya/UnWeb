"""Repository archive creation and validation for the UnWeb CLI.

Archives are created on disk (never fully buffered in memory) and are always
validated before upload.  The limits mirror the backend's own limits so the
CLI can fail fast with a clear message instead of uploading something the
server will reject.
"""

from __future__ import annotations

import os
import zipfile
from dataclasses import dataclass
from pathlib import Path

#: Maximum size of a repository archive, matching the backend limit.
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
#: Maximum number of files placed into a generated archive.
MAX_ARCHIVE_FILES = 20_000
#: Maximum uncompressed size of a single archive member.
MAX_MEMBER_BYTES = 100 * 1024 * 1024
#: Maximum total uncompressed size of an archive.
MAX_TOTAL_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
#: Maximum compression ratio before an archive is treated as a zip bomb.
MAX_COMPRESSION_RATIO = 200

#: Directories that are never useful in a source archive.
DEFAULT_EXCLUDED_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        ".next",
        ".cache",
        "coverage",
        ".idea",
        ".vscode",
    }
)


class ArchiveError(ValueError):
    """Raised when an archive cannot be created or is not safe to upload."""


@dataclass
class ArchiveSummary:
    """Summary information about a created or validated archive."""

    path: Path
    size_bytes: int
    file_count: int
    total_uncompressed_bytes: int


def is_zip_path(path: Path) -> bool:
    """Return whether the path looks like a ZIP archive."""
    return path.is_file() and path.suffix.lower() == ".zip"


def _is_within(root: Path, candidate: Path) -> bool:
    """Return whether ``candidate`` resolves inside ``root``."""
    try:
        candidate.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return True


def validate_zip_archive(path: Path) -> ArchiveSummary:
    """Validate a ZIP archive before it is sent to the API.

    Rejects malformed archives, path traversal entries, symbolic links,
    oversized archives, excessive file counts and zip bombs.
    """
    if not path.exists():
        raise ArchiveError(f"Archive does not exist: {path}")
    if not path.is_file():
        raise ArchiveError(f"Archive is not a regular file: {path}")

    size = path.stat().st_size
    if size == 0:
        raise ArchiveError("The archive is empty.")
    if size > MAX_ARCHIVE_BYTES:
        raise ArchiveError(
            f"The archive is {size / 1024 / 1024:.1f} MB, which exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit."
        )

    try:
        with zipfile.ZipFile(path) as archive:
            broken = archive.testzip()
            if broken is not None:
                raise ArchiveError(f"The archive is corrupt at member {broken}.")
            members = archive.infolist()
            if not members:
                raise ArchiveError("The archive contains no files.")
            if len(members) > MAX_ARCHIVE_FILES:
                raise ArchiveError(f"The archive contains {len(members)} entries, exceeding the {MAX_ARCHIVE_FILES} file limit.")

            total_uncompressed = 0
            for member in members:
                name = member.filename
                if name.startswith("/") or name.startswith("\\"):
                    raise ArchiveError(f"The archive contains an absolute path: {name}")
                normalised = name.replace("\\", "/")
                if ".." in normalised.split("/"):
                    raise ArchiveError(f"The archive contains a path traversal entry: {name}")
                # Unix symlinks are stored with the high bit of external_attr set.
                if (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ArchiveError(f"The archive contains a symbolic link: {name}")
                if member.file_size > MAX_MEMBER_BYTES:
                    raise ArchiveError(f"The archive member {name} expands beyond the allowed size.")
                total_uncompressed += member.file_size
                if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise ArchiveError("The archive expands beyond the allowed uncompressed size.")

            if total_uncompressed > 0:
                ratio = total_uncompressed / size
                if ratio > MAX_COMPRESSION_RATIO:
                    raise ArchiveError(
                        f"The archive expands {ratio:.0f}x, which exceeds the {MAX_COMPRESSION_RATIO}x compression limit."
                    )
    except zipfile.BadZipFile as exc:
        raise ArchiveError(f"The file is not a valid ZIP archive: {exc}") from exc
    except OSError as exc:
        raise ArchiveError(f"Could not read the archive: {exc}") from exc

    return ArchiveSummary(path=path, size_bytes=size, file_count=len(members), total_uncompressed_bytes=total_uncompressed)


def _iter_files(root: Path, excluded: frozenset[str]) -> list[Path]:
    """Collect the regular files to include in an archive."""
    collected: list[Path] = []
    for directory, directory_names, file_names in os.walk(root, followlinks=False):
        directory_names[:] = sorted(name for name in directory_names if name not in excluded)
        current = Path(directory)
        for file_name in sorted(file_names):
            candidate = current / file_name
            if candidate.is_symlink():
                # Symlinks are skipped rather than followed; following them could
                # read files outside the requested directory.
                continue
            if not candidate.is_file():
                continue
            if not _is_within(root, candidate):
                continue
            collected.append(candidate)
            if len(collected) > MAX_ARCHIVE_FILES:
                raise ArchiveError(f"The directory contains more than {MAX_ARCHIVE_FILES} files.")
    return collected


def create_archive(
    directory: Path,
    destination: Path,
    excluded: frozenset[str] = DEFAULT_EXCLUDED_DIRECTORIES,
) -> ArchiveSummary:
    """Create a bounded ZIP archive from ``directory`` on disk.

    The archive is written to ``destination`` so the upload can be streamed
    from disk instead of being buffered in memory.
    """
    root = directory.resolve()
    if not root.exists():
        raise ArchiveError(f"The directory does not exist: {directory}")
    if not root.is_dir():
        raise ArchiveError(f"The path is not a directory: {directory}")

    files = _iter_files(root, excluded)
    if not files:
        raise ArchiveError("The directory contains no files to analyse.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for candidate in files:
            relative = candidate.relative_to(root).as_posix()
            try:
                archive.write(candidate, arcname=relative)
            except OSError as exc:
                raise ArchiveError(f"Could not add {relative} to the archive: {exc}") from exc
            written += 1
            if written % 500 == 0:
                if destination.stat().st_size > MAX_ARCHIVE_BYTES:
                    raise ArchiveError(
                        f"The generated archive exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit."
                    )

    size = destination.stat().st_size
    if size > MAX_ARCHIVE_BYTES:
        raise ArchiveError(f"The generated archive exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit.")
    return ArchiveSummary(path=destination, size_bytes=size, file_count=written, total_uncompressed_bytes=size)
