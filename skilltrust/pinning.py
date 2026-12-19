"""Rug-pull pinning: hash every file, detect later changes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .scanner import iter_files

LOCK_NAME = "skilltrust.lock.json"


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_hashes(target: Path) -> dict[str, str]:
    base = target if target.is_dir() else target.parent
    hashes: dict[str, str] = {}
    for path in iter_files(target):
        if path.name == LOCK_NAME:
            continue
        try:
            rel = str(path.relative_to(base))
        except ValueError:
            rel = path.name
        hashes[rel] = _hash(path)
    return dict(sorted(hashes.items()))


def pin(target: Path) -> Path:
    target = target.expanduser()
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")
    lock_path = (target if target.is_dir() else target.parent) / LOCK_NAME
    payload = {"version": 1, "algorithm": "sha256", "files": compute_hashes(target)}
    lock_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock_path


def verify(target: Path) -> list[str]:
    """Return human-readable differences; empty list means intact."""
    target = target.expanduser()
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")
    lock_path = (target if target.is_dir() else target.parent) / LOCK_NAME
    if not lock_path.exists():
        raise FileNotFoundError(f"no lock file found: {lock_path} (run `skilltrust pin` first)")
    locked: dict[str, str] = json.loads(lock_path.read_text(encoding="utf-8")).get("files", {})
    current = compute_hashes(target)
    problems: list[str] = []
    for rel in sorted(set(locked) | set(current)):
        if rel not in current:
            problems.append(f"removed: {rel}")
        elif rel not in locked:
            problems.append(f"added: {rel}")
        elif locked[rel] != current[rel]:
            problems.append(f"changed: {rel}")
    return problems
