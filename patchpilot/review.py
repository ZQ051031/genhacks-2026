"""Workspace, review decisions, and guarded changes to source files."""

import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

from .scanner import digest, scan_tree, source_lines, validate_source

GITHUB_URL = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/?", re.ASCII)


class ReviewError(Exception):
    """A scan, decision, or edit could not safely proceed."""


def atomic_write(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def recovery_directory(project, target):
    override = os.environ.get("PATCHPILOT_RECOVERY_DIR")
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    directory = Path(override) if override else base / "patchpilot" / "recovery"
    directory = directory.expanduser().resolve()
    if directory.is_relative_to(project) or any(
        os.path.lexists(parent / ".git") for parent in (directory, *directory.parents)
    ):
        raise ReviewError("Set PATCHPILOT_RECOVERY_DIR to a private directory outside the project and any Git worktree.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    if os.name == "posix" and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
        raise ReviewError(f"Recovery directory must be owned by you and private (mode 0700): {directory}")
    if info.st_dev != target.parent.stat().st_dev:
        raise ReviewError(
            "Recovery and source must be on the same filesystem. Set PATCHPILOT_RECOVERY_DIR "
            f"to a private directory outside the project on that filesystem. Configured recovery: {directory}"
        )
    return Path(tempfile.mkdtemp(prefix="apply-", dir=directory))


def publish_source(target, expected, updated, project):
    recovery = recovery_directory(project, target)
    before, after, staged, probe = (recovery / name for name in ("before", "after", "staged", "probe"))
    installed = False
    try:
        atomic_write(after, updated)
        atomic_write(staged, updated)
        os.link(staged, probe)
        probe.unlink()
        target.rename(before)
        mode = before.lstat().st_mode
        if not stat.S_ISREG(mode) or digest(before.read_bytes()) != expected:
            raise ReviewError("The file changed while applying the patch; rescan before applying.")
        staged.chmod(stat.S_IMODE(mode) & 0o777)
        # Link only into a vacant path. An editor's replacement must never be overwritten.
        os.link(staged, target)
        installed = True
        if digest(target.read_bytes()) != digest(updated):
            raise ReviewError("The file changed while applying the patch; rescan before applying.")
    except (OSError, ReviewError) as error:
        reason = ("The file changed while applying the patch; rescan before applying."
                  if isinstance(error, FileExistsError) else str(error))
        where = f" Recovery copies: {recovery}" if os.path.lexists(before) else ""
        raise ReviewError(f"{reason}{where}") from error
    finally:
        detached = os.path.lexists(before)
        try:
            if detached and not installed:
                try:
                    os.link(before, target, follow_symlinks=False)
                except FileExistsError:
                    pass
                except OSError as error:
                    raise ReviewError(f"Could not restore {target}. Recovery copies: {recovery}") from error
        finally:
            staged.unlink(missing_ok=True)
            if not detached:
                probe.unlink(missing_ok=True)
                after.unlink(missing_ok=True)
                recovery.rmdir()
    return recovery


def state_home():
    return Path(os.environ.get("PATCHPILOT_HOME", Path.home() / ".patchpilot")).expanduser().resolve()


class Store:
    def __init__(self, home):
        self.home = home
        self.file = home / "review.json"

    def load(self):
        try:
            return json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ReviewError("No scan is available. Scan a repository first.") from None
        except (OSError, ValueError) as error:
            raise ReviewError("Could not read the local review state.") from error

    def save(self, state):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write(self.file, json.dumps(state, ensure_ascii=False, indent=2).encode("utf-8"))

    @contextmanager
    def locked(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            with closing(sqlite3.connect(self.home / "review.lock")) as lock, lock:
                lock.execute("BEGIN IMMEDIATE")
                yield
        except sqlite3.Error as error:
            raise ReviewError("Could not lock the review state. Close other PatchPilot instances and retry.") from error

    def refresh(self, state):
        current = self.load()
        if current["run_id"] != state["run_id"]:
            raise ReviewError("The active scan changed. Reload and review again.")
        state.update(current)

    def scan(self, source):
        if not source:
            raise ReviewError("Enter a local directory or a public GitHub URL.")
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        run_id = uuid4().hex
        if "://" in source or source.startswith("git@"):
            if not GITHUB_URL.fullmatch(source) or any(part in {".", ".."} for part in source.rstrip("/").split("/")[-2:]):
                raise ReviewError("Use a local directory or a public https://github.com/OWNER/REPO URL.")
            root = self.home / "clones" / run_id
            root.parent.mkdir(mode=0o700, exist_ok=True)
            env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "GH_"))}
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false")
            try:
                subprocess.run(
                    ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "http.followRedirects=false",
                     "-c", "protocol.file.allow=never", "clone", "--depth", "1", "--template=",
                     "--", source, str(root)],
                    env=env, capture_output=True, check=True, timeout=90,
                )
            except (OSError, subprocess.SubprocessError):
                raise ReviewError("Could not clone the public GitHub repository. Check the URL, network, and Git installation.") from None
        else:
            root = Path(source).expanduser().resolve()
            if not root.is_dir():
                raise ReviewError("The local path is not a directory.")
        languages = {}
        findings, files, warnings, scanned = scan_tree(root, languages)
        state = {
            "run_id": run_id, "source": source, "root": str(root),
            "findings": findings, "files": files, "warnings": warnings, "scanned": scanned, "languages": languages,
        }
        with self.locked():
            self.save(state)
        return state

    def find(self, state, finding_id):
        for finding in state["findings"]:
            if finding["id"] == finding_id:
                return finding
        raise ReviewError("Unknown finding ID.")

    def decide(self, state, finding_id, decision):
        if decision not in {"approved", "rejected"}:
            raise ReviewError("Choose approve or reject.")
        with self.locked():
            self.refresh(state)
            finding = self.find(state, finding_id)
            if not finding["patch"]:
                raise ReviewError("No patch draft is available for this finding.")
            if finding["status"] == "applied":
                raise ReviewError("This patch has already been applied.")
            if decision == "approved":
                source_snapshot(state, finding)
            finding["status"] = decision
            self.save(state)

    def apply(self, state, finding_id):
        with self.locked():
            self.refresh(state)
            return self.apply_approved(state, finding_id)

    def apply_approved(self, state, finding_id):
        finding = self.find(state, finding_id)
        if not finding["patch"]:
            raise ReviewError("No patch draft is available for this finding.")
        if finding["status"] != "approved":
            raise ReviewError("Only an explicitly approved patch can be applied.")
        target, snapshot, original = source_snapshot(state, finding)
        start, end = finding["start"], finding["end"]
        offset = 0
        for other in state["findings"]:
            if other["status"] != "applied" or other["path"] != finding["path"]:
                continue
            if other["end"] <= start:
                offset += len(other["replacement"]) - (other["end"] - other["start"])
            elif other["start"] < end:
                raise ReviewError("This patch overlaps an applied patch; rescan and review the remaining changes.")
        encoding = snapshot["encoding"]
        lines = source_lines(original.decode(encoding))
        candidate = "".join(lines[:start + offset] + finding["replacement"] + lines[end + offset:])
        try:
            validate_source(candidate, finding["path"])
            updated = candidate.encode(encoding)
        except (SyntaxError, UnicodeError, RecursionError):
            raise ReviewError("This patch no longer produces valid source; rescan before applying.") from None
        recovery = publish_source(target, snapshot["sha256"], updated, Path(state["root"]))
        snapshot["sha256"] = digest(updated)
        finding["status"] = "applied"
        finding["recovery"] = str(recovery)
        self.save(state)
        return target


def source_snapshot(state, finding):
    target = Path(state["root"]) / finding["path"]
    if target.resolve() != target or not target.is_file():
        raise ReviewError("Patch target is missing or now points somewhere else; rescan before reviewing it.")
    snapshot = state["files"][finding["path"]]
    original = target.read_bytes()
    if digest(original) != snapshot["sha256"]:
        raise ReviewError("The file changed since the scan or last applied patch; rescan and review again.")
    return target, snapshot, original
