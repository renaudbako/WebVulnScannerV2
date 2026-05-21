"""Git integration — incremental scanning of changed files only.

When ``--diff <ref>`` is passed, the scanner limits itself to files that
changed between *ref* and the working tree.  This makes pre-commit hooks
and PR checks sub-second on large repositories.
"""
from __future__ import annotations

import logging
import subprocess
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class GitError(RuntimeError):
    """Raised when a git operation fails."""


def _git(args: list[str], cwd: Path) -> str:
    """Run a git command and return stdout.  Raises GitError on failure."""
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            cwd=cwd,
            timeout=30,
        )
        if result.returncode != 0:
            raise GitError(result.stderr.strip())
        return result.stdout
    except FileNotFoundError:
        raise GitError("git not found in PATH")


def repo_root(path: Path) -> Optional[Path]:
    """Return the root of the git repository containing *path*, or None."""
    try:
        root = _git(["rev-parse", "--show-toplevel"], cwd=path if path.is_dir() else path.parent)
        return Path(root.strip())
    except GitError:
        return None


def changed_files(repo: Path, base_ref: str = "HEAD") -> set[Path]:
    """Return absolute paths of all files changed since *base_ref*.

    Covers:
      • committed changes between base_ref and HEAD
      • staged (index) changes
      • unstaged working-tree changes
    """
    file_paths: set[Path] = set()

    def _collect(output: str) -> None:
        for line in output.splitlines():
            rel = line.strip()
            if rel:
                abs_path = repo / rel
                if abs_path.is_file():
                    file_paths.add(abs_path)

    try:
        # Committed diff
        _collect(_git(["diff", "--name-only", base_ref, "HEAD"], cwd=repo))
    except GitError:
        # base_ref might be "HEAD" when there's only one commit
        try:
            _collect(_git(["diff-tree", "--no-commit-id", "-r", "--name-only", "HEAD"], cwd=repo))
        except GitError:
            pass

    try:
        _collect(_git(["diff", "--cached", "--name-only"], cwd=repo))   # staged
        _collect(_git(["diff", "--name-only"], cwd=repo))               # unstaged
    except GitError:
        pass

    logger.info("Diff scan: %d changed file(s) since %s", len(file_paths), base_ref)
    return file_paths


def current_commit(repo: Path) -> Optional[str]:
    """Return the short SHA of HEAD, or None if not in a git repo."""
    try:
        return _git(["rev-parse", "--short", "HEAD"], cwd=repo).strip()
    except GitError:
        return None


def current_branch(repo: Path) -> Optional[str]:
    """Return the current branch name, or None."""
    try:
        return _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo).strip()
    except GitError:
        return None
