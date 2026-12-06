"""File integrity checker: prints the SHA-256 (or SHA-1) hash of every file
in a folder. Only use it on folders you own or have written permission to test.

Usage:
    python hasher.py                      # hashes ./test_folder with SHA-256
    python hasher.py --folder my_folder   # hash a different folder
    python hasher.py --algo sha1          # stretch goal: choose SHA-1
"""

import argparse
import hashlib
import os

CHUNK_SIZE = 4096  # read 4096 bytes at a time so big files don't fill memory


def hash_file(path, algo="sha256"):
    """Return the hex hash of the file at `path`, or None if it can't be read."""
    hasher = hashlib.new(algo)
    try:
        # 'rb' = read binary, so this works for any file type (text, images, ...)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:  # empty bytes means we reached the end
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


def hash_folder(folder, algo="sha256"):
    """Hash every file directly inside `folder` and print the results."""
    if not os.path.isdir(folder):
        print(f"[!] Folder not found: {folder}")
        return {}

    results = {}
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue  # skip sub-folders
        digest = hash_file(path, algo)
        if digest is not None:
            results[name] = digest
            print(f"{digest}  {name}")
    return results


def main():
    parser = argparse.ArgumentParser(description="Print file hashes for a folder.")
    parser.add_argument("--folder", default="test_folder", help="folder to hash")
    parser.add_argument("--algo", default="sha256", choices=["sha256", "sha1"],
                        help="hash algorithm (default: sha256)")
    args = parser.parse_args()

    print(f"Algorithm: {args.algo.upper()} | Folder: {args.folder}\n")
    hash_folder(args.folder, args.algo)


if __name__ == "__main__":
    main()
