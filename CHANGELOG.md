# Changelog

## [Unreleased]

- Repository structured for multi-language reference implementations of SPEC.md, following the Dacar repository layout: canonical Python package and a JavaScript ESM port, with a C++ (microReticulum) port planned.
- Core protocol slice in both Python and JavaScript: priority grades and ordering (§2.1, §2.2), envelope wire format codec with SHA-256 payload verification (§3), and crash-safe spool directory handling with atomic-rename state transitions, expiry purging, custody moves, and seen/ replay markers (§2, §4.2, §5).
- Makefile test runner and GitHub Actions workflow running `make install && make test` across both implementations.
