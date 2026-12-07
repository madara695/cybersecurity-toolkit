# Cybersecurity Toolkit

A beginner-friendly Python project for learning defensive cybersecurity concepts.

## Features

- **Password strength checker**: gives a basic strength estimate and practical suggestions. It does not store or transmit passwords.
- **File integrity checker**: calculates SHA-256 hashes so you can compare files and detect unexpected changes.
- **URL safety checker**: performs simple offline checks for suspicious URL patterns. It is a heuristic, not a malware scanner or a guarantee that a site is safe.
- **JSON security report**: saves results locally for learning and documentation.

## Requirements

- Python 3.10 or newer
- No third-party packages required

## Run

From the project folder:

```bash
python main.py
```

Choose an option from the menu. For the file integrity checker, enter the path to a file you own or are authorized to inspect.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Safety and privacy

This toolkit is intended for education and defensive use on systems and files you own or have permission to inspect. It does not exploit vulnerabilities, scan networks, or contact URLs. Password checks happen locally; do not enter a password you use for an important account into an unfamiliar program.

## Limitations

The URL checker uses transparent pattern-based heuristics and can produce false positives or false negatives. It does not check website reputation, certificates, redirects, or page contents. The file checker reports hashes but cannot determine whether a file is malicious.

## Project goals

This project demonstrates foundational Python skills, defensive security concepts, file hashing, input validation, testing, and clear documentation.
