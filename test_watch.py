"""Week 3 tests: watch mode, logging, ignore rules, error handling, HMAC.

The watch loop takes a `sleep` function. In tests we pass our own fake sleep
that changes files "while the monitor is waiting", so tests run instantly.
Run with:  python -m pytest -v
"""

import builtins
import json

import hasher


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def run_watch(folder, tmp_path, between=None, cycles=2, config=None):
    """Run the monitor for a few cycles. `between(n)` is called instead of sleeping."""
    log_file = str(tmp_path / "filewatch.log")

    def fake_sleep(_seconds):
        if between:
            between()

    code = hasher.watch_folder(
        str(folder), str(tmp_path / "baseline.json"),
        config or str(tmp_path / "no-config.json"), log_file,
        interval=1, fresh=True, max_cycles=cycles, sleep=fake_sleep)
    log_text = open(log_file, encoding="utf-8").read()
    return code, log_text


# ---------------------------- ignore rules ----------------------------------

def test_is_ignored_matches_files_and_folders():
    patterns = ["*.tmp", ".git"]
    assert hasher.is_ignored("scratch.tmp", patterns)
    assert hasher.is_ignored("sub/deep/scratch.tmp", patterns)
    assert hasher.is_ignored(".git/config", patterns)
    assert hasher.is_ignored("project/.git/HEAD", patterns)
    assert not hasher.is_ignored("notes.txt", patterns)
    assert not hasher.is_ignored("sub/readme.md", patterns)


def test_snapshot_skips_ignored_files_and_folders(tmp_path):
    folder = tmp_path / "watched"
    write(folder / "keep.txt", "keep")
    write(folder / "junk.tmp", "junk")
    write(folder / ".git" / "config", "secret")
    snap = hasher.build_snapshot(str(folder), ignore=["*.tmp", ".git"])
    assert list(snap) == ["keep.txt"]


def test_bad_config_falls_back_to_defaults(tmp_path):
    bad = tmp_path / "filewatch.json"
    bad.write_text("{ this is not json")
    config = hasher.load_config(str(bad))
    assert "*.tmp" in config["ignore"] and config["interval"] == 5


def test_config_file_is_used(tmp_path):
    cfg = tmp_path / "filewatch.json"
    cfg.write_text(json.dumps({"interval": 2, "ignore": ["*.bak"]}))
    config = hasher.load_config(str(cfg))
    assert config == {"interval": 2, "ignore": ["*.bak"]}


# ---------------------------- watch: detecting changes ----------------------

def test_watch_logs_and_alerts_on_edit(tmp_path, capsys):
    folder = tmp_path / "watched"
    write(folder / "a.txt", "one")
    code, log_text = run_watch(folder, tmp_path,
                               between=lambda: write(folder / "a.txt", "onE"))
    out = capsys.readouterr().out
    assert code == 0
    assert "ALERT" in out and "MODIFIED  a.txt" in out
    assert "MODIFIED: a.txt" in log_text
    assert "| INFO |" in log_text  # has a level and a timestamp column


def test_watch_reports_added_and_deleted(tmp_path, capsys):
    folder = tmp_path / "watched"
    write(folder / "old.txt", "bye")

    def change():
        (folder / "old.txt").unlink()
        write(folder / "new.txt", "hello")

    _, log_text = run_watch(folder, tmp_path, between=change)
    assert "ADDED: new.txt" in log_text
    assert "DELETED: old.txt" in log_text


def test_watch_quiet_when_nothing_changes(tmp_path, capsys):
    folder = tmp_path / "watched"
    write(folder / "a.txt", "one")
    _, log_text = run_watch(folder, tmp_path, cycles=3)
    assert "ALERT" not in capsys.readouterr().out
    assert "MODIFIED" not in log_text and "ADDED" not in log_text


def test_ignored_files_never_trigger_alerts(tmp_path, capsys):
    folder = tmp_path / "watched"
    write(folder / "a.txt", "one")
    cfg = tmp_path / "filewatch.json"
    cfg.write_text(json.dumps({"ignore": ["*.tmp", ".git"]}))

    def change():
        write(folder / "editor-swap.tmp", "temp data")      # new ignored file
        write(folder / ".git" / "index", "git noise")       # ignored folder

    _, log_text = run_watch(folder, tmp_path, between=change, config=str(cfg))
    assert "ALERT" not in capsys.readouterr().out
    assert "editor-swap" not in log_text
    assert "index" not in log_text
    assert "ADDED" not in log_text


# ---------------------------- watch: surviving errors -----------------------

def fake_open_factory(monkeypatch, bad_name, error):
    """Make opening a file called `bad_name` (in binary mode) raise `error`."""
    real_open = builtins.open

    def fake_open(path, mode="r", *args, **kwargs):
        if str(path).endswith(bad_name) and "b" in mode:
            raise error
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)


def test_permission_error_is_logged_and_monitor_keeps_running(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "watched"
    write(folder / "ok.txt", "fine")
    write(folder / "locked.txt", "secret")

    state = {"locked": False}
    real_open = builtins.open

    def fake_open(path, mode="r", *args, **kwargs):
        if state["locked"] and str(path).endswith("locked.txt") and "b" in mode:
            raise PermissionError(13, "Permission denied")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)

    def lock_then_change():
        state["locked"] = True                      # file becomes unreadable
        write(folder / "ok.txt", "changed!")        # but another file changes

    code, log_text = run_watch(folder, tmp_path, between=lock_then_change)
    out = capsys.readouterr().out
    assert code == 0                                # monitor did NOT crash
    assert "Permission denied" in log_text          # the error was logged
    assert "MODIFIED: ok.txt" in log_text           # and it kept watching
    assert "DELETED: locked.txt" not in log_text    # locked != deleted
    assert "DELETED   locked.txt" not in out


def test_file_that_disappears_during_scan_does_not_crash(tmp_path, monkeypatch):
    folder = tmp_path / "watched"
    write(folder / "ghost.txt", "boo")
    write(folder / "real.txt", "here")
    fake_open_factory(monkeypatch, "ghost.txt", FileNotFoundError(2, "gone"))
    snap = hasher.build_snapshot(str(folder))
    assert list(snap) == ["real.txt"]


def test_ctrl_c_exits_cleanly(tmp_path, capsys):
    folder = tmp_path / "watched"
    write(folder / "a.txt", "one")

    def press_ctrl_c(_seconds):
        raise KeyboardInterrupt

    code = hasher.watch_folder(
        str(folder), str(tmp_path / "baseline.json"), str(tmp_path / "none.json"),
        str(tmp_path / "filewatch.log"), interval=1, fresh=True, sleep=press_ctrl_c)
    assert code == 0                                # no traceback, normal exit
    assert "Monitor stopped" in capsys.readouterr().out
    assert "stopped by user" in (tmp_path / "filewatch.log").read_text()


# ---------------------------- stretch: HMAC ---------------------------------

def test_signed_baseline_verifies_with_correct_key(tmp_path):
    snap = {"a.txt": {"hash": "abc", "size": 1, "mtime": 1.0}}
    path = str(tmp_path / "baseline.json")
    hasher.save_baseline(snap, path, key="s3cret")
    assert hasher.load_baseline(path, key="s3cret") == ("sha256", snap)


def test_tampered_baseline_is_detected(tmp_path, capsys):
    snap = {"a.txt": {"hash": "abc", "size": 1, "mtime": 1.0}}
    path = tmp_path / "baseline.json"
    hasher.save_baseline(snap, str(path), key="s3cret")

    data = json.loads(path.read_text())
    data["files"]["a.txt"]["hash"] = "evil"         # attacker edits the baseline
    path.write_text(json.dumps(data))

    assert hasher.load_baseline(str(path), key="s3cret") is None
    assert "SIGNATURE INVALID" in capsys.readouterr().out


def test_wrong_key_is_rejected(tmp_path):
    snap = {"a.txt": {"hash": "abc", "size": 1, "mtime": 1.0}}
    path = str(tmp_path / "baseline.json")
    hasher.save_baseline(snap, path, key="right")
    assert hasher.load_baseline(path, key="wrong") is None
