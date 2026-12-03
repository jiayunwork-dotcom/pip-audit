"""
Two-phase "fix plan" workflows for `pip-audit`.

A fix plan decouples the decision of *what* to change from the act of
changing it:

* `pip-audit --fix --write-fix-plan PLAN --disable-pip --no-deps -r FILE ...`
  audits the given requirement files and writes a JSON plan describing the
  exact new contents of every input file, without modifying the inputs.
* `pip-audit --apply-fix-plan PLAN -r FILE ...` writes the planned contents
  back, but only if every input file is still byte-for-byte identical to
  what the plan was generated from. Applying a plan never contacts the
  vulnerability service.

The requirement files accepted by these workflows are deliberately stricter
than general `requirements.txt` files: every line must be a `name==version`
pin, a blank line, or a comment (trailing comments are allowed).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._dependency_source.interface import DependencySource
from pip_audit._fix import ResolvedFixVersion
from pip_audit._service.interface import Dependency, ResolvedDependency

logger = logging.getLogger(__name__)

# Filenames (relative to the current directory) used to coordinate
# `--apply-fix-plan` runs.
_LOCK_FILENAME = ".pip-audit-fix-plan.lock"
_JOURNAL_FILENAME = ".pip-audit-fix-plan.journal"

# A `name==version` pin line, with optional surrounding whitespace and an
# optional trailing comment. As with `pip`, a trailing comment must be
# separated from the pin by whitespace.
_PIN_LINE_RE = re.compile(
    r"""
    ^[ \t]*
    (?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)
    [ \t]*==[ \t]*
    (?P<version>[^\s\#]+)
    [ \t]*
    (?:[ \t]+\#.*)?
    $
    """,
    re.VERBOSE,
)

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class FixPlanError(Exception):
    """
    Raised for any user-facing fix plan error.

    The CLI turns these into exit code 2.
    """

    pass


@dataclass(frozen=True)
class _Pin:
    """
    A single `name==version` pin found while parsing a requirement file.
    """

    name: str
    """
    The canonicalized (PEP 503) package name.
    """

    version: Version
    """
    The pinned version.
    """

    line_number: int
    """
    The 1-based line number of the pin, for error messages.
    """

    line_index: int
    """
    The 0-based index of the pin's line within the file's lines.
    """

    version_span: tuple[int, int]
    """
    The start and end offsets of the version string within the line.
    """


@dataclass(frozen=True)
class RequirementSnapshot:
    """
    An immutable snapshot of a single requirement file's contents.
    """

    relpath: str
    """
    The file's POSIX-style path, relative to the current directory.
    """

    abspath: Path
    """
    The file's absolute path.
    """

    content: bytes
    """
    The file's raw bytes at snapshot time.
    """

    text: str
    """
    The file's contents decoded as UTF-8.
    """

    pins: list[_Pin]
    """
    The `name==version` pins found in the file.
    """

    @property
    def sha256(self) -> str:
        """
        The lowercase hex SHA-256 digest of the file's original bytes.
        """
        return hashlib.sha256(self.content).hexdigest()


@dataclass(frozen=True)
class _PlanEntry:
    """
    A single validated `files` entry from a fix plan.
    """

    relpath: str
    before_sha256: str
    after: str

    @property
    def after_bytes(self) -> bytes:
        """
        The planned file contents, encoded as UTF-8.
        """
        return self.after.encode("utf-8")


class SnapshotDependencySource(DependencySource):
    """
    A `DependencySource` that yields dependencies captured in requirement
    file snapshots, without touching the underlying files.
    """

    def __init__(self, deps: list[ResolvedDependency]) -> None:
        """
        Create a new `SnapshotDependencySource` over the given dependencies.
        """
        self._deps = deps

    def collect(self) -> Iterator[Dependency]:
        """
        Yield the snapshot's dependencies.
        """
        yield from self._deps

    def fix(self, fix_version: ResolvedFixVersion) -> None:
        """
        Not supported: snapshots are inert and are never fixed in place.
        """
        raise NotImplementedError("snapshot dependency sources cannot be fixed")


def snapshot_requirements(paths: list[Path]) -> list[RequirementSnapshot]:
    """
    Validate and snapshot each of the given requirement files.

    Every file must live under the current directory, must be reachable
    without traversing any symlinks, must be a regular UTF-8 file, and must
    contain only `name==version` pins, blank lines, and comments. Package
    names are canonicalized (lowercased, with runs of `.`, `_`, and `-`
    folded into a single `-`), and every pin for the same package must agree
    on the version.

    Duplicate paths are collapsed. Raises `FixPlanError` on any input error.
    """
    cwd = Path(os.getcwd())
    snapshots: list[RequirementSnapshot] = []
    seen: set[str] = set()
    for path in paths:
        relpath, abspath = _normalize_input_file(path, cwd)
        if relpath in seen:
            continue
        seen.add(relpath)
        try:
            content = abspath.read_bytes()
        except OSError as e:
            raise FixPlanError(f"{relpath}: unable to read requirement file: {e}") from e
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as e:
            raise FixPlanError(f"{relpath}: requirement file must be UTF-8: {e}") from e
        pins = _parse_snapshot(relpath, text)
        snapshots.append(RequirementSnapshot(relpath, abspath, content, text, pins))

    # Every pin for the same (canonicalized) package must agree on the
    # version, both within and across files.
    versions: dict[str, Version] = {}
    for snapshot in snapshots:
        for pin in snapshot.pins:
            existing = versions.setdefault(pin.name, pin.version)
            if existing != pin.version:
                raise FixPlanError(
                    f"{snapshot.relpath}: line {pin.line_number}: package {pin.name} "
                    f"is pinned to conflicting versions ({existing} != {pin.version})"
                )

    return snapshots


def snapshot_dependencies(snapshots: list[RequirementSnapshot]) -> list[ResolvedDependency]:
    """
    Return one `ResolvedDependency` per pinned package in the snapshots.
    """
    deps: dict[str, ResolvedDependency] = {}
    for snapshot in snapshots:
        for pin in snapshot.pins:
            deps.setdefault(pin.name, ResolvedDependency(pin.name, pin.version))
    return list(deps.values())


def build_fix_plan(
    snapshots: list[RequirementSnapshot], fixes: dict[str, Version]
) -> dict[str, Any]:
    """
    Build the fix plan for the given snapshots.

    `fixes` maps canonicalized package names to their resolved fix versions;
    every occurrence of those packages' version strings in the snapshots is
    replaced, and nothing else is modified. Files with no replacements are
    listed with their original contents.
    """
    files = [
        {
            "path": snapshot.relpath,
            "before_sha256": snapshot.sha256,
            "after": _render_snapshot(snapshot, fixes),
        }
        for snapshot in snapshots
    ]
    return {"files": files}


def write_fix_plan(plan_path: Path, plan: dict[str, Any]) -> None:
    """
    Write the fix plan to `plan_path` as JSON, atomically.
    """
    payload = json.dumps(plan, indent=2) + "\n"
    try:
        _atomic_write(plan_path, payload.encode("utf-8"))
    except OSError as e:
        raise FixPlanError(f"unable to write fix plan to {plan_path}: {e}") from e


def read_fix_plan(plan_path: Path) -> list[_PlanEntry]:
    """
    Read and validate the fix plan at `plan_path`.

    Raises `FixPlanError` if the plan is missing, malformed, or contains
    unsafe paths.
    """
    try:
        raw = plan_path.read_bytes()
    except OSError as e:
        raise FixPlanError(f"unable to read fix plan {plan_path}: {e}") from e
    try:
        plan = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise FixPlanError(f"{plan_path}: invalid fix plan: {e}") from e
    return _validate_plan_entries(plan, plan_path)


def apply_fix_plan(plan_path: Path, requirement_paths: list[Path]) -> tuple[int, int]:
    """
    Apply the fix plan at `plan_path` to the given requirement files.

    The requirement files must be the same set of files recorded in the plan
    and must satisfy the same path restrictions as plan generation. Each
    file is written only if its current contents still match the digest
    recorded in the plan; if every file already has the planned contents the
    apply succeeds without writing anything. Concurrent applies in the same
    directory are serialized, and an apply interrupted mid-batch is first
    completed (or found unrecoverable) by the next apply.

    Returns the number of files written and the number of files in the plan.
    Raises `FixPlanError` on any failure, in which case nothing in the batch
    is written.
    """
    entries = read_fix_plan(plan_path)

    cwd = Path(os.getcwd())
    plan_abspath = Path(os.path.abspath(plan_path))
    targets: dict[str, Path] = {}
    for path in requirement_paths:
        relpath, abspath = _normalize_input_file(path, cwd)
        if abspath == plan_abspath:
            raise FixPlanError("the fix plan must not be one of the requirement files")
        targets.setdefault(relpath, abspath)

    plan_paths = {entry.relpath for entry in entries}
    if set(targets) != plan_paths:
        raise FixPlanError(
            "the requirement files do not match the fix plan: "
            f"plan covers {sorted(plan_paths)}, got {sorted(targets)}"
        )

    with _directory_lock(cwd):
        _recover_interrupted_batch(cwd)

        # Verify the whole batch before writing anything: every file must
        # either already have the planned contents or still match the
        # digest recorded in the plan.
        pending: list[tuple[Path, bytes]] = []
        for entry in entries:
            abspath = targets[entry.relpath]
            try:
                current = abspath.read_bytes()
            except OSError as e:
                raise FixPlanError(f"{entry.relpath}: unable to read requirement file: {e}") from e
            if current == entry.after_bytes:
                continue
            if hashlib.sha256(current).hexdigest() != entry.before_sha256:
                raise FixPlanError(
                    f"{entry.relpath}: file has been modified since the fix plan was "
                    "generated; not applying this batch"
                )
            pending.append((abspath, entry.after_bytes))

        if not pending:
            logger.info("fix plan already applied; nothing to do")
            return (0, len(entries))

        # Journal the batch before writing, so that an interrupted apply can
        # be completed by a subsequent one.
        _write_journal(cwd, entries)
        try:
            for abspath, data in pending:
                _atomic_write(abspath, data)
        except OSError as e:
            raise FixPlanError(f"unable to apply fix plan: {e}") from e
        try:
            (cwd / _JOURNAL_FILENAME).unlink()
        except OSError:
            # A subsequent apply will recover from the leftover journal.
            logger.warning(f"unable to remove apply journal {_JOURNAL_FILENAME}")

        return (len(pending), len(entries))


def _normalize_input_file(path: Path, cwd: Path) -> tuple[str, Path]:
    """
    Resolve `path` against `cwd` without following any symlinks, returning
    the file's POSIX-style path relative to `cwd` and its absolute path.

    Raises `FixPlanError` if the path escapes the current directory,
    traverses a symlink, or is not a regular file.
    """
    abspath = Path(os.path.abspath(path))
    try:
        relpath = abspath.relative_to(cwd)
    except ValueError:
        raise FixPlanError(
            f"{path}: requirement file must be within the current directory"
        ) from None

    current = cwd
    for part in relpath.parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as e:
            raise FixPlanError(f"{path}: unable to stat {current}: {e}") from e
        if stat.S_ISLNK(st.st_mode):
            raise FixPlanError(f"{path}: path traverses a symlink: {current}")
        if not stat.S_ISDIR(st.st_mode):
            raise FixPlanError(f"{path}: not a directory: {current}")

    try:
        st = os.lstat(abspath)
    except OSError as e:
        raise FixPlanError(f"{path}: unable to stat requirement file: {e}") from e
    if stat.S_ISLNK(st.st_mode):
        raise FixPlanError(f"{path}: requirement file must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise FixPlanError(f"{path}: requirement file must be a regular file")

    return relpath.as_posix(), abspath


def _parse_snapshot(relpath: str, text: str) -> list[_Pin]:
    """
    Parse a snapshot's text into pins, rejecting any line that is not a
    `name==version` pin, a blank line, or a comment.
    """
    pins: list[_Pin] = []
    lines = text.split("\n")
    for index, line in enumerate(lines):
        body = line[:-1] if line.endswith("\r") else line
        stripped = body.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _PIN_LINE_RE.match(body)
        if match is None:
            raise FixPlanError(
                f"{relpath}: line {index + 1}: expected `name==version`, a comment, or a blank line"
            )
        version_string = match.group("version")
        try:
            version = Version(version_string)
        except InvalidVersion:
            raise FixPlanError(
                f"{relpath}: line {index + 1}: invalid version: {version_string}"
            ) from None
        pins.append(
            _Pin(
                name=canonicalize_name(match.group("name")),
                version=version,
                line_number=index + 1,
                line_index=index,
                version_span=match.span("version"),
            )
        )
    return pins


def _render_snapshot(snapshot: RequirementSnapshot, fixes: dict[str, Version]) -> str:
    """
    Render the snapshot's planned contents: the original text with each
    fixed package's version string replaced in place.
    """
    if not fixes:
        return snapshot.text
    lines = snapshot.text.split("\n")
    for pin in snapshot.pins:
        new_version = fixes.get(pin.name)
        if new_version is None:
            continue
        start, end = pin.version_span
        line = lines[pin.line_index]
        lines[pin.line_index] = f"{line[:start]}{new_version}{line[end:]}"
    return "\n".join(lines)


def _validate_plan_entries(plan: Any, source: Path) -> list[_PlanEntry]:
    """
    Validate the decoded JSON of a fix plan, returning its file entries.
    """
    if not isinstance(plan, dict) or not isinstance(plan.get("files"), list):
        raise FixPlanError(f"{source}: invalid fix plan: expected an object with a 'files' list")
    entries: list[_PlanEntry] = []
    seen: set[str] = set()
    for item in plan["files"]:
        if not isinstance(item, dict):
            raise FixPlanError(f"{source}: invalid fix plan: 'files' entries must be objects")
        path, before_sha256, after = item.get("path"), item.get("before_sha256"), item.get("after")
        if not (
            isinstance(path, str) and isinstance(before_sha256, str) and isinstance(after, str)
        ):
            raise FixPlanError(
                f"{source}: invalid fix plan: each entry must have string "
                "'path', 'before_sha256', and 'after' fields"
            )
        relpath = _validate_plan_relpath(path, source)
        if not _SHA256_RE.fullmatch(before_sha256):
            raise FixPlanError(
                f"{source}: invalid fix plan: 'before_sha256' must be a lowercase "
                f"hex SHA-256 digest: {before_sha256}"
            )
        if relpath in seen:
            raise FixPlanError(f"{source}: invalid fix plan: duplicate path: {relpath}")
        seen.add(relpath)
        entries.append(_PlanEntry(relpath, before_sha256, after))
    return entries


def _validate_plan_relpath(path: str, source: Path) -> str:
    """
    Validate a path recorded in a fix plan, returning its normalized
    POSIX-style relative form.
    """
    relpath = PurePosixPath(path)
    if relpath.is_absolute() or not relpath.parts or ".." in relpath.parts:
        raise FixPlanError(f"{source}: invalid fix plan: unsafe path: {path}")
    return relpath.as_posix()


def _write_journal(cwd: Path, entries: list[_PlanEntry]) -> None:
    """
    Record the batch being applied in the directory's apply journal.
    """
    payload = json.dumps(
        {
            "files": [
                {"path": e.relpath, "before_sha256": e.before_sha256, "after": e.after}
                for e in entries
            ]
        }
    )
    try:
        _atomic_write(cwd / _JOURNAL_FILENAME, payload.encode("utf-8"))
    except OSError as e:
        raise FixPlanError(f"unable to write apply journal: {e}") from e


def _recover_interrupted_batch(cwd: Path) -> None:
    """
    Complete a previous apply that was interrupted mid-batch, if any.

    Every journaled file must either still match its original digest (in
    which case the planned contents are written) or already have the planned
    contents. Raises `FixPlanError` without modifying anything if any file
    matches neither.
    """
    journal = cwd / _JOURNAL_FILENAME
    if not journal.exists():
        return

    entries = read_fix_plan(journal)

    # Classify every journaled file before writing anything, so that an
    # unrecoverable file leaves the scene untouched.
    pending: list[tuple[Path, bytes]] = []
    for entry in entries:
        abspath = cwd / entry.relpath
        try:
            current = abspath.read_bytes()
        except OSError as e:
            raise FixPlanError(
                f"cannot recover interrupted apply: {entry.relpath}: unable to read "
                f"file: {e}; leaving files untouched"
            ) from e
        if current == entry.after_bytes:
            continue
        if hashlib.sha256(current).hexdigest() == entry.before_sha256:
            pending.append((abspath, entry.after_bytes))
        else:
            raise FixPlanError(
                f"cannot recover interrupted apply: {entry.relpath} matches neither "
                "the original digest nor the planned contents; leaving files untouched"
            )

    try:
        for abspath, data in pending:
            _atomic_write(abspath, data)
    except OSError as e:
        raise FixPlanError(f"cannot recover interrupted apply: {e}") from e
    try:
        journal.unlink()
    except OSError:
        logger.warning(f"unable to remove apply journal {journal}")


def _atomic_write(path: Path, data: bytes) -> None:
    """
    Write `data` to `path` atomically, preserving the file's existing
    permissions if it already exists.
    """
    fd, tmpname = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as io:
            io.write(data)
            io.flush()
            os.fsync(io.fileno())
        try:
            os.chmod(tmpname, stat.S_IMODE(os.lstat(path).st_mode))
        except OSError:
            pass
        os.replace(tmpname, path)
    except BaseException:
        try:
            os.unlink(tmpname)
        except OSError:
            pass
        raise


@contextmanager
def _directory_lock(cwd: Path) -> Iterator[None]:
    """
    Hold an exclusive advisory lock on the directory, serializing concurrent
    applies. The lock is released automatically if the process dies.
    """
    try:
        fd = os.open(cwd / _LOCK_FILENAME, os.O_RDWR | os.O_CREAT, 0o666)
        try:
            _lock_fd(fd)
        except BaseException:
            os.close(fd)
            raise
    except OSError as e:
        raise FixPlanError(f"unable to acquire the apply lock: {e}") from e
    try:
        yield
    finally:
        try:
            _unlock_fd(fd)
        except OSError:
            pass
        os.close(fd)


if os.name == "nt":  # pragma: no cover

    def _lock_fd(fd: int) -> None:
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]

    def _unlock_fd(fd: int) -> None:
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]

else:

    def _lock_fd(fd: int) -> None:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)

    def _unlock_fd(fd: int) -> None:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
