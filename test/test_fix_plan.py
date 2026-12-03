from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

import pytest
from packaging.version import Version

import pip_audit._cli
from pip_audit._fix_plan import (
    FixPlanError,
    apply_fix_plan,
    build_fix_plan,
    read_fix_plan,
    snapshot_dependencies,
    snapshot_requirements,
    write_fix_plan,
)
from pip_audit._service.interface import VulnerabilityResult, VulnerabilityService


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_plan(workdir: Path, files: dict[str, str], afters: dict[str, str]) -> Path:
    """
    Write a fix plan covering `files`, using `afters` for the planned contents
    (defaulting to the original contents).
    """
    entries = []
    for relpath, content in files.items():
        entries.append(
            {
                "path": relpath,
                "before_sha256": _sha256(content.encode()),
                "after": afters.get(relpath, content),
            }
        )
    plan_path = workdir / "plan.json"
    plan_path.write_text(json.dumps({"files": entries}))
    return plan_path


class TestSnapshotRequirements:
    def test_parses_pins_comments_and_blanks(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text(
            "# a comment\n"
            "\n"
            "   \n"
            "foo==1.0\n"
            "bar==2.0  # a trailing comment\n"
            "\tbaz == 3.0\t\n"
            "  # another comment\n"
        )
        (snap,) = snapshot_requirements([req])
        assert [(p.name, p.version) for p in snap.pins] == [
            ("foo", Version("1.0")),
            ("bar", Version("2.0")),
            ("baz", Version("3.0")),
        ]

    def test_canonicalizes_names(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("Foo_Bar==1.0\nfoo-bar==1.0\nfoo.bar==1.0\n")
        (snap,) = snapshot_requirements([req])
        assert [p.name for p in snap.pins] == ["foo-bar"] * 3
        assert [dep.name for dep in snapshot_dependencies([snap])] == ["foo-bar"]

    def test_conflicting_versions_rejected(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0\n")
        second.write_text("foo==1.1\n")
        with pytest.raises(FixPlanError, match="conflicting versions"):
            snapshot_requirements([first, second])

    def test_equivalent_versions_accepted(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0\n")
        second.write_text("foo==1.0.0\n")
        snapshots = snapshot_requirements([first, second])
        assert len(snapshot_dependencies(snapshots)) == 1

    @pytest.mark.parametrize(
        "line",
        [
            "foo",
            "foo>=1.0",
            "foo==1.0,==2.0",
            "foo==1.0 --hash=sha256:abc",
            "foo==1.0#comment",
            "foo==",
            "==1.0",
            "-r other.txt",
            "--index-url https://example.com",
            "https://example.com/pkg.tar.gz",
            "git+https://example.com/repo.git",
            "-e .",
        ],
    )
    def test_invalid_lines_rejected(self, workdir, line):
        req = workdir / "requirements.txt"
        req.write_text(f"foo==1.0\n{line}\n")
        with pytest.raises(FixPlanError, match="line 2"):
            snapshot_requirements([req])

    def test_invalid_version_rejected(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0..0\n")
        with pytest.raises(FixPlanError, match="invalid version"):
            snapshot_requirements([req])

    def test_non_utf8_rejected(self, workdir):
        req = workdir / "requirements.txt"
        req.write_bytes(b"foo==1.0\n\xff\xfe\n")
        with pytest.raises(FixPlanError, match="UTF-8"):
            snapshot_requirements([req])

    def test_missing_file_rejected(self, workdir):
        with pytest.raises(FixPlanError):
            snapshot_requirements([workdir / "missing.txt"])

    def test_outside_cwd_rejected(self, workdir):
        with pytest.raises(FixPlanError, match="within the current directory"):
            snapshot_requirements([workdir / ".." / "outside.txt"])
        with pytest.raises(FixPlanError, match="within the current directory"):
            snapshot_requirements([Path("/etc/hostname")])

    def test_subdirectory_accepted(self, workdir):
        subdir = workdir / "sub"
        subdir.mkdir()
        req = subdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        (snap,) = snapshot_requirements([req])
        assert snap.relpath == "sub/requirements.txt"

    def test_symlink_file_rejected(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        link = workdir / "link.txt"
        link.symlink_to(req)
        with pytest.raises(FixPlanError, match="symlink"):
            snapshot_requirements([link])

    def test_symlinked_directory_rejected(self, workdir):
        subdir = workdir / "sub"
        subdir.mkdir()
        (subdir / "requirements.txt").write_text("foo==1.0\n")
        link = workdir / "link"
        link.symlink_to(subdir, target_is_directory=True)
        with pytest.raises(FixPlanError, match="symlink"):
            snapshot_requirements([link / "requirements.txt"])

    def test_directory_rejected(self, workdir):
        with pytest.raises(FixPlanError, match="regular file"):
            snapshot_requirements([workdir])

    def test_duplicate_paths_collapse(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        snapshots = snapshot_requirements([req, Path("./requirements.txt"), req])
        assert len(snapshots) == 1

    def test_snapshot_is_byte_exact(self, workdir):
        req = workdir / "requirements.txt"
        content = b"foo==1.0\r\n# comment\r\n"
        req.write_bytes(content)
        (snap,) = snapshot_requirements([req])
        assert snap.content == content
        assert snap.sha256 == _sha256(content)


class TestBuildFixPlan:
    def test_replaces_only_version_strings(self, workdir):
        req = workdir / "requirements.txt"
        content = "# header\nfoo==1.0  # keep me\n\nbar==2.0\n"
        req.write_text(content)
        snapshots = snapshot_requirements([req])
        plan = build_fix_plan(snapshots, {"foo": Version("1.1")})
        assert plan == {
            "files": [
                {
                    "path": "requirements.txt",
                    "before_sha256": _sha256(content.encode()),
                    "after": "# header\nfoo==1.1  # keep me\n\nbar==2.0\n",
                }
            ]
        }

    def test_unchanged_files_are_listed(self, workdir):
        req = workdir / "requirements.txt"
        content = "bar==2.0\n"
        req.write_text(content)
        snapshots = snapshot_requirements([req])
        plan = build_fix_plan(snapshots, {"foo": Version("1.1")})
        assert plan["files"][0]["after"] == content

    def test_replaces_every_occurrence(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0\n")
        second.write_text("foo==1.0  # pinned\n")
        snapshots = snapshot_requirements([first, second])
        plan = build_fix_plan(snapshots, {"foo": Version("1.1")})
        assert [f["after"] for f in plan["files"]] == ["foo==1.1\n", "foo==1.1  # pinned\n"]

    def test_preserves_crlf_and_missing_final_newline(self, workdir):
        req = workdir / "requirements.txt"
        req.write_bytes(b"foo==1.0\r\nbar==2.0")
        snapshots = snapshot_requirements([req])
        plan = build_fix_plan(snapshots, {"foo": Version("1.1"), "bar": Version("2.1")})
        assert plan["files"][0]["after"] == "foo==1.1\r\nbar==2.1"


class TestReadFixPlan:
    def test_roundtrip(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        snapshots = snapshot_requirements([req])
        plan = build_fix_plan(snapshots, {"foo": Version("1.1")})
        plan_path = workdir / "plan.json"
        write_fix_plan(plan_path, plan)
        (entry,) = read_fix_plan(plan_path)
        assert entry.relpath == "requirements.txt"
        assert entry.before_sha256 == _sha256(b"foo==1.0\n")
        assert entry.after == "foo==1.1\n"

    def test_missing_plan(self, workdir):
        with pytest.raises(FixPlanError, match="unable to read"):
            read_fix_plan(workdir / "missing.json")

    @pytest.mark.parametrize(
        "payload",
        [
            "not json",
            "[1, 2]",
            "{}",
            '{"files": {}}',
            '{"files": [1]}',
            '{"files": [{"path": "a", "before_sha256": "b"}]}',
            '{"files": [{"path": "a", "before_sha256": "b", "after": 1}]}',
            '{"files": [{"path": "a", "before_sha256": "' + "z" * 64 + '", "after": "x"}]}',
            '{"files": [{"path": "/abs", "before_sha256": "' + "a" * 64 + '", "after": "x"}]}',
            '{"files": [{"path": "../up", "before_sha256": "' + "a" * 64 + '", "after": "x"}]}',
        ],
    )
    def test_invalid_plans(self, workdir, payload):
        plan_path = workdir / "plan.json"
        plan_path.write_text(payload)
        with pytest.raises(FixPlanError, match="invalid fix plan"):
            read_fix_plan(plan_path)

    def test_duplicate_paths_rejected(self, workdir):
        plan_path = workdir / "plan.json"
        entry = {"path": "a.txt", "before_sha256": "a" * 64, "after": "x"}
        plan_path.write_text(json.dumps({"files": [entry, entry]}))
        with pytest.raises(FixPlanError, match="duplicate"):
            read_fix_plan(plan_path)


class TestApplyFixPlan:
    def test_writes_planned_contents(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        plan_path = _make_plan(
            workdir, {"requirements.txt": "foo==1.0\n"}, {"requirements.txt": "foo==1.1\n"}
        )
        written, total = apply_fix_plan(plan_path, [req])
        assert (written, total) == (1, 1)
        assert req.read_text() == "foo==1.1\n"

    def test_already_applied(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.1\n")
        plan_path = _make_plan(
            workdir, {"requirements.txt": "foo==1.0\n"}, {"requirements.txt": "foo==1.1\n"}
        )
        written, total = apply_fix_plan(plan_path, [req])
        assert (written, total) == (0, 1)

    def test_modified_file_blocks_batch(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0\n")
        second.write_text("bar==2.0 # edited\n")
        plan_path = _make_plan(
            workdir,
            {"first.txt": "foo==1.0\n", "second.txt": "bar==2.0\n"},
            {"first.txt": "foo==1.1\n", "second.txt": "bar==2.1\n"},
        )
        with pytest.raises(FixPlanError, match="modified"):
            apply_fix_plan(plan_path, [first, second])
        # Nothing in the batch is written.
        assert first.read_text() == "foo==1.0\n"
        assert second.read_text() == "bar==2.0 # edited\n"

    def test_file_set_mismatch(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0\n")
        second.write_text("bar==2.0\n")
        plan_path = _make_plan(workdir, {"first.txt": "foo==1.0\n"}, {})
        with pytest.raises(FixPlanError, match="do not match"):
            apply_fix_plan(plan_path, [first, second])
        with pytest.raises(FixPlanError, match="do not match"):
            apply_fix_plan(plan_path, [second])

    def test_plan_must_not_be_a_requirement_file(self, workdir):
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0\n")
        plan_path = _make_plan(workdir, {"requirements.txt": "foo==1.0\n"}, {})
        with pytest.raises(FixPlanError, match="must not be one of the requirement files"):
            apply_fix_plan(plan_path, [req, plan_path])

    def test_recovers_interrupted_batch(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        files = {"first.txt": "foo==1.0\n", "second.txt": "bar==2.0\n"}
        afters = {"first.txt": "foo==1.1\n", "second.txt": "bar==2.1\n"}
        plan_path = _make_plan(workdir, files, afters)

        # Simulate an apply that died after writing only the first file.
        first.write_text("foo==1.1\n")
        second.write_text("bar==2.0\n")
        (workdir / ".pip-audit-fix-plan.journal").write_text(plan_path.read_text())

        written, total = apply_fix_plan(plan_path, [first, second])
        assert (written, total) == (0, 2)
        assert first.read_text() == "foo==1.1\n"
        assert second.read_text() == "bar==2.1\n"
        assert not (workdir / ".pip-audit-fix-plan.journal").exists()

    def test_unrecoverable_batch_preserves_scene(self, workdir):
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        files = {"first.txt": "foo==1.0\n", "second.txt": "bar==2.0\n"}
        afters = {"first.txt": "foo==1.1\n", "second.txt": "bar==2.1\n"}
        plan_path = _make_plan(workdir, files, afters)

        # The previous batch was interrupted *and* the first file was
        # subsequently edited to some third state.
        first.write_text("foo==9.9\n")
        second.write_text("bar==2.0\n")
        journal = workdir / ".pip-audit-fix-plan.journal"
        journal.write_text(plan_path.read_text())

        with pytest.raises(FixPlanError, match="leaving files untouched"):
            apply_fix_plan(plan_path, [first, second])
        assert first.read_text() == "foo==9.9\n"
        assert second.read_text() == "bar==2.0\n"
        assert journal.exists()

    def test_concurrent_applies_are_serial(self, workdir):
        req = workdir / "requirements.txt"
        original = "foo==1.0\n"
        req.write_text(original)
        plan_path = _make_plan(
            workdir, {"requirements.txt": original}, {"requirements.txt": "foo==1.1\n"}
        )

        results = []

        def apply():
            results.append(apply_fix_plan(plan_path, [req]))

        threads = [threading.Thread(target=apply) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert req.read_text() == "foo==1.1\n"
        # Every apply succeeded; exactly one of them did the writing.
        assert sorted(results) == [(0, 1), (0, 1), (0, 1), (1, 1)]


def _run_cli(monkeypatch, args, capsys=None):
    """
    Invoke the CLI with `args`, returning the `SystemExit` code.

    When `capsys` is supplied, its captured output is drained first and the
    `(code, captured)` tuple is returned instead.
    """
    if capsys is not None:
        capsys.readouterr()
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        code = e.code
    else:
        code = 0
    if capsys is not None:
        return code, capsys.readouterr()
    return code


def _use_service(monkeypatch, service):
    monkeypatch.setattr(pip_audit._cli, "PyPIService", lambda **kw: service)


_WRITE_PLAN_BASE = ["--progress-spinner", "off", "--fix", "--disable-pip", "--no-deps"]


class TestWriteFixPlanCli:
    def test_writes_plan_and_leaves_inputs_untouched(
        self, workdir, monkeypatch, capsys, vuln_service
    ):
        _use_service(monkeypatch, vuln_service())
        req = workdir / "requirements.txt"
        content = "foo==1.0.0  # pinned\n# comment\n\nbar==2.0\n"
        req.write_text(content)
        plan_path = workdir / "plan.json"

        code, captured = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
            capsys,
        )
        assert code == 0
        assert "Found 1 known vulnerability in 1 package" in captured.err
        # The input file is left untouched.
        assert req.read_text() == content

        plan = json.loads(plan_path.read_text())
        assert plan == {
            "files": [
                {
                    "path": "requirements.txt",
                    "before_sha256": _sha256(content.encode()),
                    "after": "foo==1.1.0  # pinned\n# comment\n\nbar==2.0\n",
                }
            ]
        }

    def test_lists_unchanged_files(self, workdir, monkeypatch, vuln_service):
        _use_service(monkeypatch, vuln_service())
        first = workdir / "first.txt"
        second = workdir / "second.txt"
        first.write_text("foo==1.0.0\n")
        second.write_text("bar==2.0\n")

        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE
            + ["--write-fix-plan", "plan.json", "-r", "first.txt", "-r", "second.txt"],
        )
        assert code == 0
        plan = json.loads((workdir / "plan.json").read_text())
        assert [f["path"] for f in plan["files"]] == ["first.txt", "second.txt"]
        assert plan["files"][0]["after"] == "foo==1.1.0\n"
        assert plan["files"][1]["after"] == "bar==2.0\n"

    def test_no_vulnerabilities(self, workdir, monkeypatch, capsys, vuln_service):
        _use_service(monkeypatch, vuln_service())
        req = workdir / "requirements.txt"
        req.write_text("foo==1.1.0\n")

        code, captured = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
            capsys,
        )
        assert code == 0
        assert "No known vulnerabilities found" in captured.err
        plan = json.loads((workdir / "plan.json").read_text())
        assert plan["files"][0]["after"] == "foo==1.1.0\n"

    def test_unfixable_vulnerability_exits_1(self, workdir, monkeypatch, capsys):
        class UnfixableService(VulnerabilityService):
            def query(self, spec):
                return spec, [
                    VulnerabilityResult(
                        id="fake-id",
                        description="no fix available",
                        fix_versions=[],
                        aliases=set(),
                    )
                ]

        _use_service(monkeypatch, UnfixableService())
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0.0\n")
        plan_path = workdir / "plan.json"

        code, _ = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
            capsys,
        )
        assert code == 1
        assert not plan_path.exists()

    def test_invalid_input_exits_2(self, workdir, monkeypatch, vuln_service):
        _use_service(monkeypatch, vuln_service())
        req = workdir / "requirements.txt"
        req.write_text("foo>=1.0\n")
        plan_path = workdir / "plan.json"

        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
        )
        assert code == 2
        assert not plan_path.exists()

    @pytest.mark.parametrize(
        "args",
        [
            # Without --fix.
            ["--disable-pip", "--no-deps", "--write-fix-plan", "plan.json", "-r", "r.txt"],
            # Without --disable-pip.
            ["--fix", "--no-deps", "--write-fix-plan", "plan.json", "-r", "r.txt"],
            # Without --no-deps.
            ["--fix", "--disable-pip", "--write-fix-plan", "plan.json", "-r", "r.txt"],
            # Without -r.
            ["--fix", "--disable-pip", "--no-deps", "--write-fix-plan", "plan.json"],
            # With --dry-run.
            [
                "--fix",
                "--disable-pip",
                "--no-deps",
                "--dry-run",
                "--write-fix-plan",
                "plan.json",
                "-r",
                "r.txt",
            ],
            # With --locked.
            [
                "--fix",
                "--disable-pip",
                "--no-deps",
                "--locked",
                "--write-fix-plan",
                "plan.json",
                "-r",
                "r.txt",
            ],
            # With --public-only.
            [
                "--fix",
                "--disable-pip",
                "--no-deps",
                "--public-only",
                "--write-fix-plan",
                "plan.json",
                "-r",
                "r.txt",
            ],
            # Both plan modes at once.
            [
                "--fix",
                "--disable-pip",
                "--no-deps",
                "--write-fix-plan",
                "plan.json",
                "--apply-fix-plan",
                "plan.json",
                "-r",
                "r.txt",
            ],
        ],
    )
    def test_usage_errors_exit_2(self, workdir, monkeypatch, args):
        (workdir / "r.txt").write_text("foo==1.0.0\n")
        assert _run_cli(monkeypatch, args) == 2
        assert not (workdir / "plan.json").exists()

    def test_plan_path_must_not_be_a_requirement_file(self, workdir, monkeypatch, vuln_service):
        _use_service(monkeypatch, vuln_service())
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0.0\n")
        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "requirements.txt", "-r", "requirements.txt"],
        )
        assert code == 2
        assert req.read_text() == "foo==1.0.0\n"

    def test_unwritable_plan_path_exits_2(self, workdir, monkeypatch, vuln_service):
        _use_service(monkeypatch, vuln_service())
        (workdir / "requirements.txt").write_text("foo==1.0.0\n")
        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE
            + ["--write-fix-plan", "no/such/dir/plan.json", "-r", "requirements.txt"],
        )
        assert code == 2

    def test_snapshot_used_throughout(self, workdir, monkeypatch, vuln_service):
        req = workdir / "requirements.txt"
        content = "foo==1.0.0\n"
        req.write_text(content)

        service = vuln_service()
        original_query = service.query

        def query_and_edit(spec):
            # Simulate a concurrent editor: the file changes after the audit
            # has snapshotted it but before the service answers.
            req.write_text("foo==9.9.9\n")
            return original_query(spec)

        service.query = query_and_edit
        _use_service(monkeypatch, service)

        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
        )
        assert code == 0
        plan = json.loads((workdir / "plan.json").read_text())
        # The plan reflects the snapshot, not the edited file.
        assert plan["files"][0]["before_sha256"] == _sha256(content.encode())
        assert plan["files"][0]["after"] == "foo==1.1.0\n"


class TestApplyFixPlanCli:
    def _write_plan(self, workdir, monkeypatch, vuln_service, content="foo==1.0.0\n"):
        _use_service(monkeypatch, vuln_service())
        (workdir / "requirements.txt").write_text(content)
        code = _run_cli(
            monkeypatch,
            _WRITE_PLAN_BASE + ["--write-fix-plan", "plan.json", "-r", "requirements.txt"],
        )
        assert code == 0
        return workdir / "plan.json"

    def test_apply_and_reapply(self, workdir, monkeypatch, capsys, vuln_service):
        self._write_plan(workdir, monkeypatch, vuln_service)
        req = workdir / "requirements.txt"

        code, captured = _run_cli(
            monkeypatch, ["--apply-fix-plan", "plan.json", "-r", "requirements.txt"], capsys
        )
        assert code == 0
        assert "updated 1 of 1 files" in captured.err
        assert req.read_text() == "foo==1.1.0\n"

        code, captured = _run_cli(
            monkeypatch, ["--apply-fix-plan", "plan.json", "-r", "requirements.txt"], capsys
        )
        assert code == 0
        assert "already applied" in captured.err
        assert req.read_text() == "foo==1.1.0\n"

    def test_apply_never_constructs_service(self, workdir, monkeypatch, vuln_service):
        self._write_plan(workdir, monkeypatch, vuln_service)

        def explode(**kw):
            raise AssertionError("apply must not contact the vulnerability service")

        monkeypatch.setattr(pip_audit._cli, "PyPIService", explode)
        code = _run_cli(monkeypatch, ["--apply-fix-plan", "plan.json", "-r", "requirements.txt"])
        assert code == 0

    def test_apply_modified_file_exits_2(self, workdir, monkeypatch, vuln_service):
        self._write_plan(workdir, monkeypatch, vuln_service)
        req = workdir / "requirements.txt"
        req.write_text("foo==1.0.0  # edited after planning\n")

        code = _run_cli(monkeypatch, ["--apply-fix-plan", "plan.json", "-r", "requirements.txt"])
        assert code == 2
        assert req.read_text() == "foo==1.0.0  # edited after planning\n"

    @pytest.mark.parametrize(
        "args",
        [
            # Without -r.
            ["--apply-fix-plan", "plan.json"],
            # With --fix.
            ["--apply-fix-plan", "plan.json", "--fix", "-r", "requirements.txt"],
            # With --dry-run.
            ["--apply-fix-plan", "plan.json", "--dry-run", "-r", "requirements.txt"],
            # With --locked.
            ["--apply-fix-plan", "plan.json", "--locked", "-r", "requirements.txt"],
            # With --public-only.
            ["--apply-fix-plan", "plan.json", "--public-only", "-r", "requirements.txt"],
        ],
    )
    def test_usage_errors_exit_2(self, workdir, monkeypatch, args):
        (workdir / "requirements.txt").write_text("foo==1.0.0\n")
        (workdir / "plan.json").write_text('{"files": []}')
        assert _run_cli(monkeypatch, args) == 2

    def test_missing_plan_exits_2(self, workdir, monkeypatch):
        (workdir / "requirements.txt").write_text("foo==1.0.0\n")
        code = _run_cli(monkeypatch, ["--apply-fix-plan", "missing.json", "-r", "requirements.txt"])
        assert code == 2
