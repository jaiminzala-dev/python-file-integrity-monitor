# Python File Integrity Monitor

A beginner-friendly defensive endpoint-security project that uses SHA-256 hashes to detect whether files have been added, modified, or deleted since a trusted baseline was created.

## Features

- Creates a SHA-256 baseline for a file or directory.
- Detects added, modified, and deleted files.
- Reports unchanged files.
- Uses only Python's standard library.
- Stores baseline information locally in a JSON file.

## Requirements

- Python 3.8 or later
- No third-party packages

## How to use

Open a terminal in this project folder.

### 1. Create a baseline

For a directory:

```bash
python integrity_monitor.py baseline ./sample_files
```

Or monitor one file:

```bash
python integrity_monitor.py baseline ./sample_files/example.txt
```

### 2. Check for changes

```bash
python integrity_monitor.py check
```

The tool reads the monitored path from the saved baseline. You can also supply a path:

```bash
python integrity_monitor.py check ./sample_files
```

## Try a safe test

1. Create a folder named `sample_files`.
2. Put a text file inside it.
3. Create a baseline using the command above.
4. Edit the text file, add another file, or delete a test file.
5. Run the check command again and review the reported changes.

## Important security notes

- Use this tool only on files and systems you own or are authorized to monitor.
- Keep the baseline in a trusted, protected location. If an attacker can alter both the monitored files and the baseline, they may hide changes.
- Create a baseline only after verifying that the files are in a known-good state.
- A changed hash indicates a file changed; it does not prove the change is malicious.
- This is an educational project, not a replacement for enterprise endpoint detection and response (EDR), antivirus, or centralized logging.
- The tool does not run continuously or block file changes.

## Learning outcomes

This project demonstrates file handling, SHA-256 hashing, dictionaries, JSON, command-line arguments, and basic defensive security monitoring.

## License

MIT License. See [LICENSE](LICENSE).
