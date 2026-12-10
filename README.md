# File Hasher / Integrity Monitor

A small Python tool that fingerprints every file in a folder (including subfolders) with SHA-256. If even one character in a file changes, its hash changes.

- **Week 1:** print the hash of every file.
- **Week 2:** save a **baseline** of all hashes, then **check** the folder against it to report **added, modified and deleted** files. This is how file integrity monitors work.

## Legal and Ethical Note

**Scanning or attacking systems you do not own or have written permission to test is illegal.** This tool only monitors your own `test_folder`. Never point it at, or use similar techniques on, computers, networks or files that belong to someone else without their written permission.

## How to Run

Requires Python 3. Tests need pytest (`pip install pytest`).

```
python hasher.py hash                 # Week 1: print every file's hash
python hasher.py baseline             # Week 2: save hashes to baseline.json
python hasher.py check                # Week 2: compare the folder to the baseline
```

Options: `--folder other_folder`, `--baseline other.json`, and `--algo sha1` (for `hash` and `baseline`).
`check` automatically uses the same algorithm the baseline was created with.

`check` exits with code 0 when nothing changed and 1 when something changed (or on error), so other programs can react to it.

## Week 2 Demo

1. `python hasher.py baseline` saves the starting fingerprints.
2. `python hasher.py check` prints `No changes detected.`
3. In `test_folder`: add a new file, edit one letter in another, and delete a third.
4. `python hasher.py check` again. You get three separate sections:

```
ADDED (1)
  + file6.txt  (size 9 bytes, modified 2026-12-07 13:16:30)
MODIFIED (1)
  ~ file2.txt
      size: 21 -> 21 bytes
      time: ... -> ...
      hash: a3e15e4b4bed5d31... -> a776df3b59373092...
DELETED (1)
  - file5.txt  (was 31 bytes)
```

## Run the Tests

```
python -m pytest -v
```

The 11 tests use pytest's `tmp_path` fixture (a fresh temporary folder per test) so they never touch your real `test_folder`. They cover added, modified and deleted files, unchanged folders, subfolders, the JSON round trip, a moved folder, exit codes, and a missing baseline.

## How It Works

- `hash_file(path)` opens a file in binary mode (`'rb'`) and feeds it to the hash function in 4096-byte chunks, so it works on any file type and uses little memory.
- `build_snapshot(folder)` uses `os.walk` to visit every folder and subfolder and builds a dictionary: `relative path -> {hash, size, mtime}`. Paths are relative (e.g. `notes/sub.txt`), so the baseline still works if the folder is moved.
- `save_baseline` / `load_baseline` store and read that dictionary as JSON (`baseline.json`).
- `compare_snapshots(old, new)` uses set operations on the file paths:
  - added = `new_paths - old_paths`
  - deleted = `old_paths - new_paths`
  - modified = paths in both whose hashes differ
- Missing, unreadable or corrupted files print a warning instead of crashing.
- Stretch goal: size and modified time are recorded and shown in the change report.

Note: a file whose content changes always gets a new hash. Size and time are only extra detail, because they can be faked, while a changed hash cannot be hidden.

## Try It Yourself (Week 1)

1. Run `python hasher.py hash` and note the hashes.
2. Run it again. The hashes are identical because nothing changed.
3. Open `test_folder/file1.txt`, change one character, save, and run again. Only that file's hash changes.
4. Compare with your system's own tool:
   - Windows: `certutil -hashfile test_folder\file1.txt SHA256`
   - Linux/macOS: `sha256sum test_folder/file1.txt`

## Why SHA-256 Is Preferred Over SHA-1

SHA-1 is considered broken. In 2017 researchers (the SHAttered attack) produced two different files with the same SHA-1 hash, called a collision. This means an attacker could craft a malicious file that has the same SHA-1 hash as a trusted one and fool an integrity check. SHA-256 produces a longer 256-bit hash, has no known practical collision attacks, and is the current standard. SHA-1 is kept in this tool only for comparison and learning.
