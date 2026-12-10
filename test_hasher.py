"""Tests for hasher.py. Run with:  python -m pytest -v

`tmp_path` is a pytest fixture that gives every test its own fresh, empty
temporary folder, so tests never touch your real test_folder.
"""

import hashlib
import os

import hasher


def make_files(folder, files):
    """Helper: create files from a {relative_path: text} dictionary."""
    for rel, text in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def snapshot_of(folder):
    return hasher.build_snapshot(str(folder))


def test_hash_file_matches_hashlib(tmp_path):
    make_files(tmp_path, {"a.txt": "hello"})
    expected = hashlib.sha256(b"hello").hexdigest()
    assert hasher.hash_file(str(tmp_path / "a.txt")) == expected


def test_unchanged_folder_reports_no_changes(tmp_path):
    make_files(tmp_path, {"a.txt": "one", "b.txt": "two"})
    old = snapshot_of(tmp_path)
    new = snapshot_of(tmp_path)
    assert hasher.compare_snapshots(old, new) == ([], [], [])


def test_added_file_is_detected(tmp_path):
    make_files(tmp_path, {"a.txt": "one"})
    old = snapshot_of(tmp_path)
    make_files(tmp_path, {"new.txt": "brand new"})
    added, modified, deleted = hasher.compare_snapshots(old, snapshot_of(tmp_path))
    assert added == ["new.txt"]
    assert modified == [] and deleted == []


def test_modified_file_is_detected(tmp_path):
    make_files(tmp_path, {"a.txt": "one", "b.txt": "two"})
    old = snapshot_of(tmp_path)
    make_files(tmp_path, {"a.txt": "onE"})  # change one character
    added, modified, deleted = hasher.compare_snapshots(old, snapshot_of(tmp_path))
    assert modified == ["a.txt"]
    assert added == [] and deleted == []


def test_deleted_file_is_detected(tmp_path):
    make_files(tmp_path, {"a.txt": "one", "b.txt": "two"})
    old = snapshot_of(tmp_path)
    (tmp_path / "b.txt").unlink()
    added, modified, deleted = hasher.compare_snapshots(old, snapshot_of(tmp_path))
    assert deleted == ["b.txt"]
    assert added == [] and modified == []


def test_subfolders_are_included(tmp_path):
    make_files(tmp_path, {"top.txt": "x", "sub/inner.txt": "y", "sub/deep/last.txt": "z"})
    snap = snapshot_of(tmp_path)
    assert set(snap) == {"top.txt", "sub/inner.txt", "sub/deep/last.txt"}


def test_change_in_subfolder_is_detected(tmp_path):
    make_files(tmp_path, {"sub/inner.txt": "y"})
    old = snapshot_of(tmp_path)
    make_files(tmp_path, {"sub/inner.txt": "Y"})
    _, modified, _ = hasher.compare_snapshots(old, snapshot_of(tmp_path))
    assert modified == ["sub/inner.txt"]


def test_baseline_roundtrip_and_moved_folder(tmp_path):
    """Baseline saved to JSON and loaded back is identical, and still works
    after the folder is renamed, because paths are relative."""
    folder = tmp_path / "original"
    make_files(folder, {"a.txt": "one", "sub/b.txt": "two"})
    baseline = tmp_path / "baseline.json"

    snap = hasher.build_snapshot(str(folder))
    hasher.save_baseline(snap, str(baseline))
    algo, loaded = hasher.load_baseline(str(baseline))
    assert algo == "sha256" and loaded == snap

    moved = tmp_path / "moved"
    os.rename(folder, moved)
    assert hasher.compare_snapshots(loaded, hasher.build_snapshot(str(moved))) == ([], [], [])


def test_check_command_exit_codes_and_report(tmp_path, capsys):
    folder = tmp_path / "watched"
    make_files(folder, {"a.txt": "one", "b.txt": "two"})
    baseline = str(tmp_path / "baseline.json")

    assert hasher.main(["baseline", "--folder", str(folder), "--baseline", baseline]) == 0

    # unchanged -> exit code 0 and "No changes"
    assert hasher.main(["check", "--folder", str(folder), "--baseline", baseline]) == 0
    assert "No changes detected" in capsys.readouterr().out

    # add + edit + delete -> exit code 1 and all three sections reported
    make_files(folder, {"c.txt": "three", "a.txt": "ONE"})
    (folder / "b.txt").unlink()
    assert hasher.main(["check", "--folder", str(folder), "--baseline", baseline]) == 1
    out = capsys.readouterr().out
    assert "+ c.txt" in out and "~ a.txt" in out and "- b.txt" in out


def test_missing_baseline_does_not_crash(tmp_path, capsys):
    make_files(tmp_path, {"a.txt": "one"})
    code = hasher.main(["check", "--folder", str(tmp_path), "--baseline", str(tmp_path / "nope.json")])
    assert code == 1
    assert "Baseline not found" in capsys.readouterr().out


def test_baseline_file_inside_folder_is_not_hashed(tmp_path):
    make_files(tmp_path, {"a.txt": "one"})
    baseline = str(tmp_path / "baseline.json")
    hasher.main(["baseline", "--folder", str(tmp_path), "--baseline", baseline])
    _, files = hasher.load_baseline(baseline)
    assert "baseline.json" not in files
    assert hasher.main(["check", "--folder", str(tmp_path), "--baseline", baseline]) == 0
