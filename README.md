# File Integrity Monitor

A small Python tool that fingerprints every file in a folder (including subfolders) with SHA-256. If even one character in a file changes, its hash changes. Over three weeks it grew into a real monitor:

- **Week 1:** print the hash of every file.
- **Week 2:** save a **baseline** of all hashes, then **check** the folder to report **added, modified and deleted** files.
- **Week 3:** **watch** the folder continuously, log every change with a timestamp, show an alert, ignore noisy files, survive errors, and sign the baseline with an HMAC.

## Legal and Ethical Note

**Scanning or attacking systems you do not own or have written permission to test is illegal.** This tool only monitors your own `test_folder`. Never point it at, or use similar techniques on, computers, networks or files that belong to someone else without their written permission.

## How to Run

Requires Python 3. Tests need pytest (`pip install pytest`). On Windows, use `py` instead of `python` if `python` is not found.

```
python hasher.py hash                 # Week 1: print every file's hash
python hasher.py baseline             # Week 2: save hashes to baseline.json
python hasher.py check                # Week 2: compare the folder to the baseline
python hasher.py watch                # Week 3: monitor continuously (Ctrl+C to stop)
```

Options:

| Option | Used with | Meaning |
|---|---|---|
| `--folder NAME` | all | folder to monitor (default `test_folder`) |
| `--config FILE` | all | config file with the ignore list (default `filewatch.json`) |
| `--baseline FILE` | baseline, check, watch | baseline file (default `baseline.json`) |
| `--algo sha1` | hash, baseline | use SHA-1 instead of SHA-256 |
| `--interval N` | watch | seconds between checks (default from config: 5) |
| `--log-file FILE` | watch | log file (default `filewatch.log`) |
| `--fresh` | watch | ignore the baseline and start from the folder's current state |

`check` exits with code 0 when nothing changed and 1 when something changed (or on error).

## Week 3: Watch Mode

```
python hasher.py watch --interval 2
```

- Every N seconds the folder is scanned again and compared with the previous scan.
- Each change is written to `filewatch.log` with a timestamp and also shown on screen as a coloured alert (green = added, yellow = modified, red = deleted, plus a terminal beep).
- If a `baseline.json` exists, watch starts from it, so changes made while the monitor was off are reported straight away. Use `--fresh` to start from the current state instead.
- **Ctrl+C** stops it cleanly with no error message.

Example screen output:

```
[12:10:48] !!! ALERT: change detected !!!
  ~ MODIFIED  file1.txt
[12:10:50] !!! ALERT: change detected !!!
  + ADDED     brand_new.txt
  - DELETED   file3.txt
```

Example `filewatch.log`:

```
2026-12-10 12:10:48,918 | INFO | MODIFIED: file1.txt (size 30 -> 35 bytes, hash ed053c28e90f... -> e4143a6497fc...)
2026-12-10 12:10:50,919 | INFO | ADDED: brand_new.txt (size 4 bytes)
2026-12-10 12:10:50,919 | INFO | DELETED: file3.txt (was 43 bytes)
```

### Ignore list (`filewatch.json`)

```json
{
  "interval": 5,
  "ignore": ["*.tmp", ".git", "__pycache__", "*.log", "baseline.json", "filewatch.json"]
}
```

Patterns use `fnmatch` wildcards. A pattern matches a file name (`*.tmp`), a path (`notes/*.txt`), or any folder name along the way (`.git` ignores everything inside any `.git` folder). Ignored files never produce alerts. Editors often save by writing a temporary file first, which is why `*.tmp` is ignored by default.

### Error handling

- **Permission denied** or an unreadable folder: a warning is logged and the monitor keeps running. A file that is locked right now is **not** reported as deleted; its previous fingerprint is kept until it can be read again.
- **File disappears during a scan:** logged and skipped, no crash.
- **Broken config file:** a warning is shown and safe defaults are used.

### Stretch goal: signed baseline (HMAC)

An attacker who can edit `baseline.json` could hide their changes by editing the baseline too. To stop this, set a secret key before creating and checking the baseline:

```
set FILEWATCH_KEY=my-secret-key          (Windows cmd)
$env:FILEWATCH_KEY="my-secret-key"       (Windows PowerShell)
export FILEWATCH_KEY=my-secret-key       (Linux/macOS)
python hasher.py baseline
python hasher.py check
```

The baseline is saved with an **HMAC** (a hash that also needs the secret key). If anyone edits the file, or the key is wrong, `check` and `watch` print `BASELINE SIGNATURE INVALID` and refuse to trust it. Without the key an attacker cannot create a valid signature.

## Run the Tests

```
python -m pytest -v
```

25 tests cover everything above. They use pytest's `tmp_path` fixture (a fresh temporary folder per test) and a fake `sleep`, so they run instantly and never touch your real `test_folder`.

## How It Works

- `hash_file(path)` reads a file in 4096-byte chunks (binary mode) and returns its hash.
- `build_snapshot(folder)` uses `os.walk` to visit every folder and subfolder and builds a dictionary `relative path -> {hash, size, mtime}`. Paths are relative so a baseline still works if the folder is moved.
- `compare_snapshots(old, new)` uses set operations on the file paths: added = `new - old`, deleted = `old - new`, modified = in both with a different hash.
- `watch_folder(...)` repeats scan, compare, log and alert in a loop until Ctrl+C.
- `logging` writes timestamped lines to `filewatch.log`; warnings also appear on screen.

## Why SHA-256 Is Preferred Over SHA-1

SHA-1 is considered broken. In 2017 researchers (the SHAttered attack) produced two different files with the same SHA-1 hash, called a collision. An attacker could craft a malicious file with the same SHA-1 hash as a trusted one and fool an integrity check. SHA-256 has a longer 256-bit hash, has no known practical collision attacks, and is the current standard. SHA-1 is kept in this tool only for comparison and learning.

## Limitations

This tool polls (re-scans) on a timer, so a change that is made and reverted between two scans is missed, and large folders take longer to scan. A real production monitor would also protect the log file and run as a protected service. This is a learning project.
