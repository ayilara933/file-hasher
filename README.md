# File Hasher

A small Python tool that prints the SHA-256 hash of every file in a folder. If even one character in a file changes, its hash changes, so this is the basic idea behind file integrity monitoring.

## Legal and Ethical Note

**Scanning or attacking systems you do not own or have written permission to test is illegal.** This tool only monitors your own `test_folder`. Never point it at, or use similar techniques on, computers, networks or files that belong to someone else without their written permission.

## How to Run

Requires Python 3 (no extra packages).

```
python hasher.py
```

Options:

```
python hasher.py --folder other_folder   # hash a different folder
python hasher.py --algo sha1             # use SHA-1 instead of SHA-256
```

## How It Works

- `hash_file(path)` opens a file in binary mode (`'rb'`) and feeds it to the hash function in 4096-byte chunks, so it works on any file type and uses little memory, even for huge files.
- `hash_folder(folder)` loops over every file in the folder and prints `hash  filename`.
- Missing or unreadable files print a warning instead of crashing the script.

## Try It Yourself

1. Run `python hasher.py` and note the hashes.
2. Run it again. The hashes are identical because nothing changed.
3. Open `test_folder/file1.txt`, change one character, save, and run again. Only that file's hash changes.
4. Compare with your system's own tool:
   - Windows: `certutil -hashfile test_folder\file1.txt SHA256`
   - Linux/macOS: `sha256sum test_folder/file1.txt`

## Why SHA-256 Is Preferred Over SHA-1

SHA-1 is considered broken. In 2017 researchers (the SHAttered attack) produced two different files with the same SHA-1 hash, called a collision. This means an attacker could craft a malicious file that has the same SHA-1 hash as a trusted one and fool an integrity check. SHA-256 produces a longer 256-bit hash, has no known practical collision attacks, and is the current standard. SHA-1 is kept in this tool only for comparison and learning.
