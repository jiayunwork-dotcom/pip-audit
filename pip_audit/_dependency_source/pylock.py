"""
Collect dependencies from `pylock.toml` files.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomli
from packaging.version import InvalidVersion, Version

from pip_audit._dependency_source import DependencyFixError, DependencySource, DependencySourceError
from pip_audit._fix import ResolvedFixVersion
from pip_audit._service import Dependency, ResolvedDependency
from pip_audit._service.interface import SkippedDependency

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PyLockPackage:
    """
    A single `packages` record read from a `pylock.*.toml` lockfile.

    `name` and `version` hold the record's raw values. `version` is `None` when
    the record doesn't specify a version. `data` holds the complete record,
    including its artifacts, and `lockfile` is the path of the lockfile that
    the record came from.
    """

    name: str
    version: str | None
    data: dict[str, Any]
    lockfile: Path


class PyLockSource(DependencySource):
    """
    Wraps `pylock.*.toml` dependency collection as a dependency source.
    """

    def __init__(self, filenames: list[Path]) -> None:
        """
        Create a new `PyLockSource`.

        `filenames` provides a list of `pylock.*.toml` files to parse.
        """

        self._filenames = filenames

    def collect(self) -> Iterator[Dependency]:
        """
        Collect all of the dependencies discovered by this `PyLockSource`.

        Raises a `PyLockSourceError` on any errors.
        """
        for package in self.read_packages():
            if package.version:
                yield ResolvedDependency(package.name, Version(package.version))
            else:
                # Versions are optional in PEP 751, e.g. for source tree specifiers.
                # We mark these as skipped.
                yield SkippedDependency(package.name, "no version specified")

    def read_packages(self) -> list[PyLockPackage]:
        """
        Read every lockfile in full and return its `packages` records.

        All of the lockfiles are read before this method returns, so any data
        returned here remains valid even if the lockfiles change afterwards.

        Raises a `PyLockSourceError` if a lockfile can't be read or parsed, or
        if it has an unsupported structure.
        """
        packages: list[PyLockPackage] = []
        for filename in self._filenames:
            pylock = self._load_lockfile(filename)
            for idx, package in enumerate(pylock["packages"]):
                name = package.get("name")
                if not name:
                    raise PyLockSourceError(f"{filename}: invalid package #{idx}: no name")
                packages.append(
                    PyLockPackage(
                        name=name,
                        version=package.get("version"),
                        data=package,
                        lockfile=filename,
                    )
                )
        return packages

    def _load_lockfile(self, filename: Path) -> dict[str, Any]:
        """
        Load and structurally validate a single `pylock.*.toml` lockfile.

        Raises a `PyLockSourceError` on any errors.
        """
        try:
            with filename.open(mode="rb") as f:
                pylock = tomli.load(f)
        except OSError as e:
            raise PyLockSourceError(f"{filename}: could not read lockfile") from e
        except tomli.TOMLDecodeError as e:
            raise PyLockSourceError(f"{filename}: invalid TOML in lockfile") from e

        lock_version = pylock.get("lock-version")
        if not lock_version:
            raise PyLockSourceError(f"{filename}: missing lock-version in lockfile")

        try:
            lock_version = Version(lock_version)
        except InvalidVersion as e:
            raise PyLockSourceError(
                f"{filename}: invalid lock-version in lockfile: {lock_version}"
            ) from e
        if lock_version.major != 1:
            raise PyLockSourceError(f"{filename}: lockfile version {lock_version} is not supported")

        packages = pylock.get("packages")
        if not packages:
            raise PyLockSourceError(f"{filename}: missing packages in lockfile")
        if not isinstance(packages, list):
            raise PyLockSourceError(f"{filename}: invalid packages in lockfile")

        return pylock

    def fix(self, fix_version: ResolvedFixVersion) -> None:  # pragma: no cover
        """
        Raises `NotImplementedError` if called.

        We don't support fixing dependencies in lockfiles, since
        lockfiles should be managed/updated by their packaging tool.
        """

        raise NotImplementedError(
            "lockfiles cannot be fixed directly; use your packaging tool to perform upgrades"
        )


class PyLockSourceError(DependencySourceError):
    """A pylock-parsing specific `DependencySourceError`."""

    pass


class PyLockFixError(DependencyFixError):
    """A pylock-fizing specific `DependencyFixError`."""

    pass
