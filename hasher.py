"""File integrity monitor.

Week 1: print the hash of every file in a folder.
Week 2: save a baseline of hashes, then check the folder against it to find
        added, modified and deleted files.

Only use this on folders you own or have written permission to test.

Usage:
    python hasher.py hash     [--folder test_folder] [--algo sha256]
    python hasher.py baseline [--folder test_folder] [--baseline baseline.json]
    python hasher.py check    [--folder test_folder] [--baseline baseline.json]
(Running with no command does "hash", like Week 1.)
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime

CHUNK_SIZE = 4096  # read 4096 bytes at a time so big files don't fill memory


def hash_file(path, algo="sha256"):
    """Return the hex hash of the file at `path`, or None if it can't be read."""
    hasher = hashlib.new(algo)
    try:
        with open(path, "rb") as f:  # 'rb' = read binary, works for any file
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
    except FileNotFoundError:
        print(f"[!] File not found: {path}")
        return None
    except PermissionError:
        print(f"[!] Permission denied: {path}")
        return None
    except OSError as e:
        print(f"[!] Could not read {path}: {e}")
        return None
    return hasher.hexdigest()


def build_snapshot(folder, algo="sha256", skip=()):
    """Walk `folder` (including subfolders) and return a dictionary:

        {"relative/path.txt": {"hash": "...", "size": 123, "mtime": 1700000000.0}}

    Paths are RELATIVE to `folder` (with / slashes), so the snapshot still works
    if the folder is moved. `skip` is a collection of absolute file paths to ignore
    (used so the baseline file never hashes itself).
    """
    snapshot = {}
    skip = {os.path.abspath(p) for p in skip}

    for root, dirs, files in os.walk(folder):
        dirs.sort()  # walk in a predictable order
        for name in sorted(files):
            full_path = os.path.join(root, name)
            if os.path.abspath(full_path) in skip:
                continue
            digest = hash_file(full_path, algo)
            if digest is None:
                continue  # unreadable file: warning already printed
            try:
                info = os.stat(full_path)
            except OSError:
                continue
            rel_path = os.path.relpath(full_path, folder).replace(os.sep, "/")
            snapshot[rel_path] = {
                "hash": digest,
                "size": info.st_size,
                "mtime": info.st_mtime,
            }
    return snapshot


def save_baseline(snapshot, baseline_path, algo="sha256"):
    """Write the snapshot to a JSON file."""
    data = {"algorithm": algo, "files": snapshot}
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)


def load_baseline(baseline_path):
    """Read a baseline JSON file. Returns (algorithm, files) or None on error."""
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data["algorithm"], data["files"]
    except FileNotFoundError:
        print(f"[!] Baseline not found: {baseline_path}. Run 'baseline' first.")
    except (json.JSONDecodeError, KeyError, TypeError):
        print(f"[!] Baseline file is corrupted or not valid: {baseline_path}")
    except OSError as e:
        print(f"[!] Could not read baseline {baseline_path}: {e}")
    return None


def compare_snapshots(old, new):
    """Compare two snapshots. Returns (added, modified, deleted), each a sorted list.

    Set maths on the dictionary keys (the file paths):
        added    = in new but not in old
        deleted  = in old but not in new
        modified = in both, but the hash is different
    """
    old_paths = set(old)
    new_paths = set(new)

    added = sorted(new_paths - old_paths)
    deleted = sorted(old_paths - new_paths)
    modified = sorted(p for p in old_paths & new_paths if old[p]["hash"] != new[p]["hash"])
    return added, modified, deleted


def _fmt_time(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def format_report(old, new, added, modified, deleted):
    """Build the text report shown by the check command."""
    lines = []
    if not (added or modified or deleted):
        lines.append("No changes detected. All files match the baseline.")
        return "\n".join(lines)

    lines.append(f"ADDED ({len(added)})")
    for p in added:
        lines.append(f"  + {p}  (size {new[p]['size']} bytes, modified {_fmt_time(new[p]['mtime'])})")

    lines.append(f"MODIFIED ({len(modified)})")
    for p in modified:
        lines.append(
            f"  ~ {p}\n"
            f"      size: {old[p]['size']} -> {new[p]['size']} bytes\n"
            f"      time: {_fmt_time(old[p]['mtime'])} -> {_fmt_time(new[p]['mtime'])}\n"
            f"      hash: {old[p]['hash'][:16]}... -> {new[p]['hash'][:16]}..."
        )

    lines.append(f"DELETED ({len(deleted)})")
    for p in deleted:
        lines.append(f"  - {p}  (was {old[p]['size']} bytes)")
    return "\n".join(lines)


# ----------------------------- commands ------------------------------------

def cmd_hash(folder, algo):
    """Week 1 behaviour: print the hash of every file."""
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    snap = build_snapshot(folder, algo)
    for path, info in sorted(snap.items()):
        print(f"{info['hash']}  {path}")
    return 0


def cmd_baseline(folder, baseline_path, algo):
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    snap = build_snapshot(folder, algo, skip=[baseline_path])
    save_baseline(snap, baseline_path, algo)
    print(f"Baseline saved: {len(snap)} files -> {baseline_path}")
    return 0


def cmd_check(folder, baseline_path):
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    loaded = load_baseline(baseline_path)
    if loaded is None:
        return 1
    algo, old = loaded  # use the SAME algorithm the baseline was made with
    new = build_snapshot(folder, algo, skip=[baseline_path])
    added, modified, deleted = compare_snapshots(old, new)
    print(format_report(old, new, added, modified, deleted))
    return 1 if (added or modified or deleted) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Simple file integrity monitor.")
    sub = parser.add_subparsers(dest="command")

    for name, help_text in [("hash", "print hashes of all files"),
                            ("baseline", "save a baseline of hashes"),
                            ("check", "compare the folder to the baseline")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--folder", default="test_folder", help="folder to monitor")
        if name != "hash":
            p.add_argument("--baseline", default="baseline.json", help="baseline file")
        if name != "check":
            p.add_argument("--algo", default="sha256", choices=["sha256", "sha1"],
                           help="hash algorithm (default: sha256)")

    args = parser.parse_args(argv)
    command = args.command or "hash"
    folder = getattr(args, "folder", "test_folder")

    if command == "baseline":
        return cmd_baseline(folder, args.baseline, args.algo)
    if command == "check":
        return cmd_check(folder, args.baseline)
    return cmd_hash(folder, getattr(args, "algo", "sha256"))


if __name__ == "__main__":
    sys.exit(main())
