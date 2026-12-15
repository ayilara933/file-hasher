"""File integrity monitor.

Week 1: print the hash of every file in a folder.
Week 2: save a baseline of hashes, then check the folder against it.
Week 3: watch the folder continuously, log every change, alert on screen,
        ignore noisy files, survive errors, and sign the baseline (HMAC).

Only use this on folders you own or have written permission to test.

Usage:
    python hasher.py hash     [--folder test_folder]
    python hasher.py baseline [--folder test_folder] [--baseline baseline.json]
    python hasher.py check    [--folder test_folder] [--baseline baseline.json]
    python hasher.py watch    [--folder test_folder] [--interval 5] [--fresh]
"""

import argparse
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import sys
import time
from datetime import datetime

CHUNK_SIZE = 4096  # read 4096 bytes at a time so big files don't fill memory

DEFAULT_CONFIG = {
    "interval": 5,  # seconds between checks in watch mode
    "ignore": ["*.tmp", ".git", "__pycache__", ".pytest_cache", "*.log",
               "baseline.json", "filewatch.json"],
}

# The "logger" is the object we send messages to. Handlers decide where they go
# (the log file, the screen). See setup_logging().
log = logging.getLogger("filewatch")


# ----------------------------- logging & colours ---------------------------

def close_logging():
    """Remove and close all handlers (this also closes the log file)."""
    for handler in list(log.handlers):
        log.removeHandler(handler)
        handler.close()


def setup_logging(log_file=None):
    """Warnings always show on screen as '[!] message'.
    If `log_file` is given, EVERYTHING (info and up) is also written to it
    with a timestamp, e.g.  2026-12-10 12:30:01,123 | INFO | MODIFIED: a.txt
    """
    close_logging()
    log.setLevel(logging.INFO)
    log.propagate = False

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.WARNING)
    console.setFormatter(logging.Formatter("[!] %(message)s"))
    log.addHandler(console)

    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        log.addHandler(file_handler)


ANSI = {"red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
        "bold": "\033[1m", "reset": "\033[0m"}


def enable_colors():
    """Old Windows terminals need this trick before they show colours."""
    if os.name == "nt":
        os.system("")


def colorize(text, color):
    """Wrap text in colour codes, but only when printing to a real terminal."""
    if not sys.stdout.isatty():
        return text
    return f"{ANSI[color]}{text}{ANSI['reset']}"


# ----------------------------- hashing -------------------------------------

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
        log.warning(f"File disappeared or not found: {path}")
        return None
    except PermissionError:
        log.warning(f"Permission denied: {path}")
        return None
    except OSError as e:
        log.warning(f"Could not read {path}: {e}")
        return None
    return hasher.hexdigest()


# ----------------------------- ignore rules --------------------------------

def is_ignored(rel_path, patterns):
    """True if a relative path matches any ignore pattern.

    A pattern can match the whole path ("notes/*.txt"), the file name ("*.tmp"),
    or ANY folder name along the way (".git" ignores everything inside .git).
    """
    rel_path = rel_path.replace("\\", "/")
    parts = rel_path.split("/")
    for pattern in patterns:
        if fnmatch.fnmatch(rel_path, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def load_config(config_path):
    """Read filewatch.json. Missing or broken file -> safe defaults."""
    config = {"interval": DEFAULT_CONFIG["interval"],
              "ignore": list(DEFAULT_CONFIG["ignore"])}
    if not config_path or not os.path.exists(config_path):
        return config
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data.get("ignore"), list):
            config["ignore"] = [str(p) for p in data["ignore"]]
        if isinstance(data.get("interval"), (int, float)) and data["interval"] > 0:
            config["interval"] = data["interval"]
    except (OSError, json.JSONDecodeError, AttributeError):
        log.warning(f"Config file {config_path} is not valid. Using defaults.")
    return config


# ----------------------------- snapshots -----------------------------------

def build_snapshot(folder, algo="sha256", skip=(), ignore=(), unreadable=None):
    """Walk `folder` (including subfolders) and return a dictionary:

        {"relative/path.txt": {"hash": "...", "size": 123, "mtime": 1700000000.0}}

    skip       absolute file paths to leave out (baseline, log file, ...)
    ignore     ignore patterns, e.g. ["*.tmp", ".git"]
    unreadable if you pass a list, paths we could not read are added to it, so
               the monitor can tell "locked right now" from "really deleted".
    """
    snapshot = {}
    skip = {os.path.abspath(p) for p in skip}
    if unreadable is None:
        unreadable = []

    def rel(path):
        return os.path.relpath(path, folder).replace(os.sep, "/")

    def on_walk_error(err):
        # os.walk calls this when a folder can't be listed (e.g. permission denied)
        log.warning(f"Cannot read folder {err.filename}: {err.strerror}")
        if err.filename:
            unreadable.append(rel(err.filename))

    for root, dirs, files in os.walk(folder, onerror=on_walk_error):
        # Remove ignored folders from `dirs` so os.walk never enters them.
        dirs[:] = sorted(d for d in dirs
                         if not is_ignored(rel(os.path.join(root, d)), ignore))
        for name in sorted(files):
            full_path = os.path.join(root, name)
            rel_path = rel(full_path)
            if os.path.abspath(full_path) in skip or is_ignored(rel_path, ignore):
                continue
            digest = hash_file(full_path, algo)
            if digest is None:
                unreadable.append(rel_path)
                continue
            try:
                info = os.stat(full_path)
            except OSError as e:  # file vanished between hashing and stat
                log.warning(f"Could not get details of {full_path}: {e}")
                unreadable.append(rel_path)
                continue
            snapshot[rel_path] = {
                "hash": digest,
                "size": info.st_size,
                "mtime": info.st_mtime,
            }
    return snapshot


def filter_ignored(snapshot, ignore):
    """Drop ignored paths from a snapshot (used on an older baseline)."""
    return {p: v for p, v in snapshot.items() if not is_ignored(p, ignore)}


# ----------------------------- baseline + HMAC -----------------------------

def _signature(key, algo, files):
    """HMAC = a hash that also needs a secret key. Without the key nobody can
    create a valid signature, so edits to the baseline file are detectable."""
    payload = json.dumps({"algorithm": algo, "files": files},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def save_baseline(snapshot, baseline_path, algo="sha256", key=None):
    """Write the snapshot to a JSON file (signed if a key is given)."""
    data = {"algorithm": algo, "files": snapshot}
    if key:
        data["hmac"] = _signature(key, algo, snapshot)
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)


def load_baseline(baseline_path, key=None):
    """Read a baseline file. Returns (algorithm, files) or None on any problem.
    If `key` is given, the signature must be present and correct."""
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        algo, files = data["algorithm"], data["files"]
    except FileNotFoundError:
        print(f"[!] Baseline not found: {baseline_path}. Run 'baseline' first.")
        return None
    except (json.JSONDecodeError, KeyError, TypeError):
        print(f"[!] Baseline file is corrupted or not valid: {baseline_path}")
        return None
    except OSError as e:
        print(f"[!] Could not read baseline {baseline_path}: {e}")
        return None

    if key:
        saved = data.get("hmac")
        if not saved or not hmac.compare_digest(saved, _signature(key, algo, files)):
            print("[!] BASELINE SIGNATURE INVALID: the baseline file was changed, "
                  "is unsigned, or the key is wrong. Do not trust it.")
            return None
    elif "hmac" in data:
        print("[i] This baseline is signed, but FILEWATCH_KEY is not set, "
              "so the signature was not verified.")
    return algo, files


# ----------------------------- comparing -----------------------------------

def compare_snapshots(old, new):
    """Returns (added, modified, deleted), each a sorted list of paths.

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


# ----------------------------- watch mode ----------------------------------

def announce_changes(old, new, added, modified, deleted):
    """Log every change to the log file AND show a coloured alert on screen."""
    stamp = datetime.now().strftime("%H:%M:%S")
    print(colorize(f"[{stamp}] !!! ALERT: change detected !!!", "bold"))
    if sys.stdout.isatty():
        print("\a", end="", flush=True)  # terminal beep

    for p in added:
        log.info(f"ADDED: {p} (size {new[p]['size']} bytes)")
        print(colorize(f"  + ADDED     {p}", "green"))
    for p in modified:
        log.info(f"MODIFIED: {p} (size {old[p]['size']} -> {new[p]['size']} bytes, "
                 f"hash {old[p]['hash'][:12]}... -> {new[p]['hash'][:12]}...)")
        print(colorize(f"  ~ MODIFIED  {p}", "yellow"))
    for p in deleted:
        log.info(f"DELETED: {p} (was {old[p]['size']} bytes)")
        print(colorize(f"  - DELETED   {p}", "red"))
    sys.stdout.flush()


def watch_folder(folder, baseline_path, config_path, log_file, interval=None,
                 fresh=False, max_cycles=None, sleep=time.sleep):
    """Check the folder again and again until Ctrl+C.

    max_cycles and sleep exist so the tests can run a few quick cycles.
    """
    config = load_config(config_path)
    interval = interval or config["interval"]
    ignore = config["ignore"]
    skip = [baseline_path, log_file, config_path]
    key = os.environ.get("FILEWATCH_KEY") or None

    enable_colors()
    setup_logging(log_file)
    try:
        algo = "sha256"
        previous = None
        if not fresh and os.path.exists(baseline_path):
            loaded = load_baseline(baseline_path, key)
            if loaded is None:
                log.error("Baseline could not be trusted. Monitor not started.")
                return 1
            algo, previous = loaded
            previous = filter_ignored(previous, ignore)
            start_note = f"starting from baseline {baseline_path}"
        else:
            start_note = "starting from the folder's current state"
        if previous is None:
            previous = build_snapshot(folder, algo, skip=skip, ignore=ignore)

        log.info(f"Monitor started on '{folder}' every {interval}s ({start_note}). "
                 f"Ignoring: {', '.join(ignore)}")
        print(f"Watching '{folder}' every {interval}s, {start_note}.")
        print(f"Changes are logged to {log_file}. Press Ctrl+C to stop.\n")

        cycles = 0
        while True:
            unreadable = []
            current = build_snapshot(folder, algo, skip=skip, ignore=ignore,
                                     unreadable=unreadable)
            # A file that is locked RIGHT NOW is not "deleted": keep its old entry.
            for path in list(previous):
                if any(path == u or path.startswith(u + "/") for u in unreadable):
                    current.setdefault(path, previous[path])

            added, modified, deleted = compare_snapshots(previous, current)
            if added or modified or deleted:
                announce_changes(previous, current, added, modified, deleted)
            previous = current

            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            sleep(interval)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
        log.info("Monitor stopped by user (Ctrl+C).")
        print("Monitor stopped. Goodbye!")
    finally:
        close_logging()
    return 0


# ----------------------------- other commands ------------------------------

def cmd_hash(folder, algo, ignore):
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    snap = build_snapshot(folder, algo, ignore=ignore)
    for path, info in sorted(snap.items()):
        print(f"{info['hash']}  {path}")
    return 0


def cmd_baseline(folder, baseline_path, algo, ignore):
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    key = os.environ.get("FILEWATCH_KEY") or None
    snap = build_snapshot(folder, algo, skip=[baseline_path], ignore=ignore)
    save_baseline(snap, baseline_path, algo, key)
    signed = " (signed with HMAC)" if key else ""
    print(f"Baseline saved: {len(snap)} files -> {baseline_path}{signed}")
    return 0


def cmd_check(folder, baseline_path, ignore):
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return 1
    key = os.environ.get("FILEWATCH_KEY") or None
    loaded = load_baseline(baseline_path, key)
    if loaded is None:
        return 1
    algo, old = loaded  # use the SAME algorithm the baseline was made with
    old = filter_ignored(old, ignore)
    new = build_snapshot(folder, algo, skip=[baseline_path], ignore=ignore)
    added, modified, deleted = compare_snapshots(old, new)
    print(format_report(old, new, added, modified, deleted))
    return 1 if (added or modified or deleted) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Simple file integrity monitor.")
    sub = parser.add_subparsers(dest="command")

    for name, help_text in [("hash", "print hashes of all files"),
                            ("baseline", "save a baseline of hashes"),
                            ("check", "compare the folder to the baseline"),
                            ("watch", "keep checking the folder and alert on changes")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--folder", default="test_folder", help="folder to monitor")
        p.add_argument("--config", default="filewatch.json",
                       help="config file with the ignore list (default: filewatch.json)")
        if name != "hash":
            p.add_argument("--baseline", default="baseline.json", help="baseline file")
        if name in ("hash", "baseline"):
            p.add_argument("--algo", default="sha256", choices=["sha256", "sha1"],
                           help="hash algorithm (default: sha256)")
        if name == "watch":
            p.add_argument("--interval", type=float, default=None,
                           help="seconds between checks (default: from config, 5)")
            p.add_argument("--log-file", default="filewatch.log", help="log file")
            p.add_argument("--fresh", action="store_true",
                           help="ignore the baseline, start from the current state")

    args = parser.parse_args(argv)
    command = args.command or "hash"
    folder = getattr(args, "folder", "test_folder")

    setup_logging()  # warnings on screen; watch mode adds the log file itself
    try:
        ignore = load_config(getattr(args, "config", "filewatch.json"))["ignore"]
        if command == "baseline":
            return cmd_baseline(folder, args.baseline, args.algo, ignore)
        if command == "check":
            return cmd_check(folder, args.baseline, ignore)
        if command == "watch":
            if not os.path.isdir(folder):
                print(f"[!] Folder not found: {folder}")
                return 1
            return watch_folder(folder, args.baseline, args.config, args.log_file,
                                args.interval, args.fresh)
        return cmd_hash(folder, getattr(args, "algo", "sha256"), ignore)
    finally:
        close_logging()


if __name__ == "__main__":
    sys.exit(main())
