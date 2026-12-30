"""
Python File Integrity Monitor
Beginner-friendly defensive tool for monitoring files you own or are authorized to protect.

It creates a SHA-256 baseline and later checks whether monitored files were
modified, added, or deleted. Baseline data is stored locally in JSON.
"""

import argparse
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

BASELINE_FILE = Path("integrity_baseline.json")
CHUNK_SIZE = 1024 * 1024


def sha256_file(file_path):
    """Return the SHA-256 hash of a file without loading it all into memory."""
    digest = hashlib.sha256()
    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_files(target):
    """Collect regular files from a file or directory."""
    target = target.resolve()
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(path for path in target.rglob("*") if path.is_file())
    raise FileNotFoundError(f"Path does not exist: {target}")


def build_snapshot(target):
    """Create a mapping of relative file paths to SHA-256 hashes."""
    files = collect_files(target)
    snapshot = {}
    for file_path in files:
        # For directory scans, keep paths relative to the selected directory.
        if target.is_dir():
            key = str(file_path.relative_to(target.resolve()))
        else:
            key = file_path.name
        snapshot[key] = sha256_file(file_path)
    return snapshot


def save_baseline(snapshot, monitored_path):
    data = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "monitored_path": str(Path(monitored_path).resolve()),
        "files": snapshot,
    }
    BASELINE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_baseline():
    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            "Baseline not found. Create one first with the 'baseline' command."
        )
    return json.loads(BASELINE_FILE.read_text(encoding="utf-8"))


def compare_snapshots(old, new):
    old_files = old["files"]
    added = sorted(set(new) - set(old_files))
    deleted = sorted(set(old_files) - set(new))
    modified = sorted(
        name for name in set(old_files) & set(new)
        if old_files[name] != new[name]
    )
    unchanged = sorted(
        name for name in set(old_files) & set(new)
        if old_files[name] == new[name]
    )
    return added, modified, deleted, unchanged


def main():
    parser = argparse.ArgumentParser(
        description="Create and check a SHA-256 file integrity baseline."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline", help="Create or replace a trusted baseline."
    )
    baseline_parser.add_argument("path", help="File or directory to monitor.")

    check_parser = subparsers.add_parser(
        "check", help="Compare current files with the saved baseline."
    )
    check_parser.add_argument(
        "path", nargs="?", help="Path to check (defaults to baseline path)."
    )

    args = parser.parse_args()

    try:
        if args.command == "baseline":
            target = Path(args.path)
            snapshot = build_snapshot(target)
            save_baseline(snapshot, target)
            print(f"Baseline saved to {BASELINE_FILE.resolve()}")
            print(f"Files recorded: {len(snapshot)}")

        elif args.command == "check":
            baseline = load_baseline()
            target = Path(args.path or baseline["monitored_path"])
            current = build_snapshot(target)
            added, modified, deleted, unchanged = compare_snapshots(
                baseline, current
            )

            print("\nFILE INTEGRITY CHECK")
            print("=" * 48)
            for label, entries in (
                ("ADDED", added),
                ("MODIFIED", modified),
                ("DELETED", deleted),
                ("UNCHANGED", unchanged),
            ):
                print(f"\n{label}: {len(entries)}")
                for entry in entries:
                    print(f"  - {entry}")

            if added or modified or deleted:
                print("\nWARNING: Changes detected. Review them before taking action.")
            else:
                print("\nNo changes detected against the saved baseline.")

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
