import json
import os
import shutil
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from threading import Event

import pytest

from patchpilot.reports import render
from patchpilot.review import ReviewError, Store


@pytest.fixture
def review_case(tmp_path):
    path = tmp_path / "sample.py"
    path.write_text("import hashlib\nfingerprint = hashlib.md5(b'data')\nratio = 12 / 0\n")
    store = Store(tmp_path / ".state")
    return path, store, store.scan(str(tmp_path))


def test_pending_and_rejected_patches_cannot_apply(review_case):
    path, store, state = review_case
    before = path.read_bytes()
    item = state["findings"][0]
    with pytest.raises(ReviewError, match="explicitly approved"):
        store.apply(state, item["id"])
    store.decide(state, item["id"], "rejected")
    with pytest.raises(ReviewError, match="explicitly approved"):
        store.apply(state, item["id"])
    assert path.read_bytes() == before


def test_stale_review_snapshot_cannot_apply_a_revoked_approval(review_case):
    path, store, state = review_case
    before = path.read_bytes()
    identifier = state["findings"][0]["id"]
    store.decide(state, identifier, "approved")
    store.decide(store.load(), identifier, "rejected")
    with pytest.raises(ReviewError, match="explicitly approved"):
        store.apply(state, identifier)
    assert path.read_bytes() == before


def test_approval_is_not_application_and_offsets_are_adjusted(review_case):
    path, store, state = review_case
    before = path.read_bytes()
    for item in state["findings"]:
        store.decide(state, item["id"], "approved")
    assert path.read_bytes() == before
    for item in state["findings"]:
        store.apply(store.load(), item["id"])
    assert "_pp_hashlib.sha256" in path.read_text()
    assert "raise ValueError" in path.read_text()
    assert [item["status"] for item in store.load()["findings"]] == ["applied", "applied"]


def test_external_changes_invalidate_approval(review_case):
    path, store, state = review_case
    item = state["findings"][0]
    store.decide(state, item["id"], "approved")
    changed = path.read_text() + "# external edit\n"
    path.write_text(changed)
    with pytest.raises(ReviewError, match="file changed"):
        store.apply(state, item["id"])
    assert path.read_text() == changed


def test_concurrent_editor_save_is_not_overwritten_during_apply(tmp_path, monkeypatch, isolated_recovery):
    real_rename = Path.rename
    real_link = os.link
    timings = ["before_detach", "before_install"]
    if os.name != "nt":
        timings.append("open_handle")
    for timing in timings:
        project = tmp_path / timing
        project.mkdir()
        path = project / "sample.py"
        path.write_bytes(b"import hashlib\nfingerprint = hashlib.md5(b'data')\n")
        store = Store(project / ".state")
        state = store.scan(str(project))
        identifier = state["findings"][0]["id"]
        entered, saved = Event(), Event()
        editor_draft = path.with_suffix(".draft")
        editor_content = path.read_bytes() + b"# saved by the editor\n"
        editor_draft.write_bytes(editor_content)

        def wait_for_editor():
            entered.set()
            assert saved.wait(5)

        def save_before_detach(source, destination):
            if source == path and timing == "before_detach":
                wait_for_editor()
            return real_rename(source, destination)

        def save_before_install(source, destination, **options):
            if source.name == "staged" and destination == path and timing != "before_detach":
                wait_for_editor()
            return real_link(source, destination, **options)

        def approve_and_apply():
            store.decide(state, identifier, "approved")
            store.apply(state, identifier)

        editor_file = path.open("r+b") if timing == "open_handle" else nullcontext()
        with monkeypatch.context() as hooks, editor_file as editor, ThreadPoolExecutor(max_workers=1) as executor:
            hooks.setattr(Path, "rename", save_before_detach)
            hooks.setattr(os, "link", save_before_install)
            approval = executor.submit(approve_and_apply)
            try:
                assert entered.wait(5)
                if timing == "open_handle":
                    editor.write(editor_content)
                    editor.flush()
                else:
                    editor_draft.replace(path)
            finally:
                saved.set()
            if timing == "open_handle":
                approval.result(timeout=5)
            else:
                with pytest.raises(ReviewError, match="file changed.*Recovery copies:") as conflict:
                    approval.result(timeout=5)

        latest = store.find(store.load(), identifier)
        if timing == "open_handle":
            recovery = Path(latest["recovery"])
        else:
            recovery = Path(str(conflict.value).rsplit("Recovery copies: ", 1)[1])
        assert recovery.parent == isolated_recovery
        candidate = (recovery / "after").read_bytes()
        assert b"_pp_hashlib.sha256" in candidate
        status = latest["status"]
        if timing == "open_handle":
            assert path.read_bytes() == candidate
            assert (recovery / "before").read_bytes() == editor_content
            assert status == "applied"
        else:
            assert path.read_bytes() == editor_content
            assert status == "approved"


@pytest.mark.skipif(shutil.which("git") is None, reason="Git is needed to verify the worktree listing")
def test_credential_recovery_is_private_and_outside_git_worktree(tmp_path, monkeypatch):
    project = tmp_path / "checkout"
    source = project / "src"
    source.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    target = source / "app.py"
    original = b"API_KEY = 'FAKE_RECOVERY_FIXTURE'\n"
    target.write_bytes(original)
    store = Store(tmp_path / "review-state")
    state = store.scan(str(source))
    finding, = state["findings"]
    store.decide(state, finding["id"], "approved")

    monkeypatch.setenv("PATCHPILOT_RECOVERY_DIR", str(project / "outside-scan-but-inside-git"))
    with pytest.raises(ReviewError, match="outside the project and any Git worktree"):
        store.apply(state, finding["id"])
    assert target.read_bytes() == original

    monkeypatch.delenv("PATCHPILOT_RECOVERY_DIR")
    state_home = tmp_path / "user-state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    store.apply(state, finding["id"])
    recovery = Path(store.find(state, finding["id"])["recovery"])
    assert recovery.parent == state_home / "patchpilot" / "recovery"
    assert (recovery / "before").read_bytes() == original
    if os.name == "posix":
        assert stat.S_IMODE(recovery.stat().st_mode) == 0o700
        assert stat.S_IMODE(recovery.parent.stat().st_mode) == 0o700
    assert b"FAKE_RECOVERY_FIXTURE" not in target.read_bytes()
    listing = subprocess.check_output(
        ["git", "-C", str(project), "status", "--short", "--untracked-files=all"], text=True
    )
    assert listing.splitlines() == ["?? src/app.py"]


def test_interrupt_after_source_move_restores_original(review_case, monkeypatch, isolated_recovery):
    path, store, state = review_case
    original = path.read_bytes()
    item = state["findings"][0]
    store.decide(state, item["id"], "approved")
    rename = Path.rename

    def interrupt_after_detach(source, destination):
        result = rename(source, destination)
        if source == path:
            raise KeyboardInterrupt
        return result

    monkeypatch.setattr(Path, "rename", interrupt_after_detach)
    with pytest.raises(KeyboardInterrupt):
        store.apply(state, item["id"])

    assert path.read_bytes() == original
    assert store.find(store.load(), item["id"])["status"] == "approved"
    recovery, = isolated_recovery.glob("apply-*")
    assert (recovery / "before").read_bytes() == original


def test_overlapping_approved_edits_require_rescan(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text("import hashlib, random\nvalue = hashlib.md5(random.choice(chars))\n")
    store = Store(tmp_path / ".state")
    state = store.scan(str(tmp_path))
    first, second = state["findings"]
    for item in (first, second):
        store.decide(state, item["id"], "approved")
    store.apply(state, first["id"])
    with pytest.raises(ReviewError, match="overlaps"):
        store.apply(state, second["id"])


def test_reports_have_evidence_patches_and_decisions(review_case):
    _, store, state = review_case
    item = state["findings"][0]
    store.decide(state, item["id"], "approved")
    document = json.loads(render(state, "json"))
    assert document["summary"] == {"Critical": 0, "High": 0, "Medium": 2, "Low": 0}
    finding = document["findings"][0]
    assert finding["status"] == "approved" and finding["path"] == "sample.py"
    assert "hashlib.md5" in finding["snippet"] and "+++ b/sample.py" in finding["patch"]
    assert "replacement" not in finding
    markdown = render(state, "md")
    assert "Status: **approved**" in markdown and "```diff" in markdown
    assert "sample.py:2" in markdown and "collision-prone" in markdown


def test_public_github_source_clones_to_workspace(tmp_path, monkeypatch):
    store = Store(tmp_path / "state")

    def clone(arguments, **options):
        assert arguments[:3] == ["git", "-c", "core.hooksPath=/dev/null"]
        assert arguments[-2] == "https://github.com/example/project"
        assert options["env"]["GIT_TERMINAL_PROMPT"] == "0"
        assert options["check"] is True
        root = Path(arguments[-1])
        root.mkdir()
        (root / "code.py").write_text("ratio = 1 / 0\n")

    monkeypatch.setattr(subprocess, "run", clone)
    state = store.scan("https://github.com/example/project")
    assert Path(state["root"]).parent == tmp_path / "state" / "clones"
    assert state["findings"][0]["category"] == "Division by zero"
    with pytest.raises(ReviewError, match="public https"):
        store.scan("https://example.com/project")


def test_cli_persists_review_and_writes_reports(tmp_path, monkeypatch):
    source = tmp_path / "project"
    source.mkdir()
    file = source / "sample.py"
    file.write_text("import hashlib\nfingerprint = hashlib.md5(b'data')\nratio = 5 / 0\n")
    monkeypatch.setenv("PATCHPILOT_HOME", str(tmp_path / "state"))
    reports = tmp_path / "reports"

    def cli(*args, input=None):
        return subprocess.run([sys.executable, "-m", "patchpilot", *args], input=input,
                              text=True, capture_output=True)

    assert cli("scan", str(source), "--reports", str(reports)).returncode == 0
    assert cli("apply", "PP-001").returncode == 1
    assert cli("review", input="a\nr\n").returncode == 0
    assert "hashlib.md5" in file.read_text()
    assert cli("apply").returncode == 0
    assert "_pp_hashlib.sha256" in file.read_text() and "5 / 0" in file.read_text()
    assert cli("report", "--reports", str(reports)).returncode == 0
    exported = json.loads((reports / "patchpilot-report.json").read_text())
    assert [item["status"] for item in exported["findings"]] == ["applied", "rejected"]
    assert (reports / "patchpilot-report.md").exists()
