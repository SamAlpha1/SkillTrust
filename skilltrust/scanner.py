"""Filesystem walking and scanning."""

from __future__ import annotations

from pathlib import Path

from .checks import check_file
from .models import ScanResult

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
SKIP_FILES = {"skilltrust.lock.json"}
MAX_FILE_BYTES = 1_000_000


def iter_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        files.append(path)
    return files


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None  # binary
    return raw.decode("utf-8", errors="replace")


def scan(target: Path) -> ScanResult:
    target = target.expanduser()
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")
    base = target if target.is_dir() else target.parent
    result = ScanResult(target=str(target), files_scanned=0)
    for path in iter_files(target):
        text = _read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        try:
            rel = str(path.relative_to(base))
        except ValueError:
            rel = path.name
        result.findings.extend(check_file(rel, path, text))
    result.findings.sort(key=lambda f: (f.file, f.line, f.id))
    return result
