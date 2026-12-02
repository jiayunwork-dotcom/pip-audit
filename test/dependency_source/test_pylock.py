import pytest
from packaging.version import Version

from pip_audit._dependency_source import DependencySourceError, PyLockSource
from pip_audit._dependency_source.pylock import PyLockPackage
from pip_audit._service import ResolvedDependency, SkippedDependency


class TestPyLockSource:
    def test_basic(self, asset):
        pylock = asset("pylock.basic.toml")
        source = PyLockSource([pylock])

        deps = list(source.collect())
        assert deps == [
            ResolvedDependency(name="attrs", version=Version("25.1.0")),
            ResolvedDependency(name="cattrs", version=Version("24.1.2")),
            ResolvedDependency(name="numpy", version=Version("2.2.3")),
        ]

    def test_skipped(self, asset):
        pylock = asset("pylock.skipped.toml")
        source = PyLockSource([pylock])

        deps = list(source.collect())
        assert deps == [SkippedDependency(name="attrs", skip_reason="no version specified")]

    @pytest.mark.parametrize(
        ("name", "error"),
        [
            ("pylock.invalid.toml", "invalid TOML in lockfile"),
            ("pylock.missing-version.toml", "missing lock-version in lockfile"),
            ("pylock.invalid-version.toml", "lockfile version 666 is not supported"),
            ("pylock.invalid-lock-version.toml", "invalid lock-version in lockfile"),
            ("pylock.missing-packages.toml", "missing packages in lockfile"),
            ("pylock.invalid-packages.toml", "invalid packages in lockfile"),
            ("pylock.package-missing-name.toml", "invalid package #0: no name"),
        ],
    )
    def test_invalid_pylock(self, asset, name, error):
        pylock = asset(name)
        source = PyLockSource([pylock])

        with pytest.raises(DependencySourceError, match=error):
            list(source.collect())

    def test_read_packages(self, asset):
        basic = asset("pylock.basic.toml")
        skipped = asset("pylock.skipped.toml")
        source = PyLockSource([basic, skipped])

        packages = source.read_packages()
        assert packages == [
            PyLockPackage(name="attrs", version="25.1.0", data=packages[0].data, lockfile=basic),
            PyLockPackage(name="cattrs", version="24.1.2", data=packages[1].data, lockfile=basic),
            PyLockPackage(name="numpy", version="2.2.3", data=packages[2].data, lockfile=basic),
            PyLockPackage(name="attrs", version=None, data=packages[3].data, lockfile=skipped),
        ]
        assert packages[0].data["wheels"][0]["url"].startswith("https://files.pythonhosted.org/")
        # Files are read in full up front; paths are retained in argument order.
        assert [package.lockfile for package in packages] == [basic, basic, basic, skipped]

    def test_read_packages_missing_file(self, tmp_path):
        source = PyLockSource([tmp_path / "pylock.does-not-exist.toml"])

        with pytest.raises(DependencySourceError, match="could not read lockfile"):
            source.read_packages()

    @pytest.mark.parametrize(
        ("name", "error"),
        [
            ("pylock.invalid.toml", "invalid TOML in lockfile"),
            ("pylock.missing-version.toml", "missing lock-version in lockfile"),
            ("pylock.invalid-version.toml", "lockfile version 666 is not supported"),
            ("pylock.invalid-lock-version.toml", "invalid lock-version in lockfile"),
            ("pylock.missing-packages.toml", "missing packages in lockfile"),
            ("pylock.invalid-packages.toml", "invalid packages in lockfile"),
            ("pylock.package-missing-name.toml", "invalid package #0: no name"),
        ],
    )
    def test_read_packages_invalid(self, asset, name, error):
        source = PyLockSource([asset(name)])

        with pytest.raises(DependencySourceError, match=error):
            source.read_packages()
