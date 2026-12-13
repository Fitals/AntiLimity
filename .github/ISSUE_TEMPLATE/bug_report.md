---
name: Bug Report
about: Report a reproducible bug in AntiLimity (ACE / QuotaGuard / Installer)
title: "[Bug]: "
labels: bug
---

## Summary
A clear, concise description of the issue.

## Environment
- **AntiLimity version**: (e.g. `v0.1.4`)
- **Install method**: Release ZIP / `git clone`
- **Profile**: Clean Engine / Full Engineering Profile
- **Autonomy mode**: `request_review` / `default` / `auto` / `turbo` / `admin`
- **UltraCode**: `OFF` / `ON` (tier: `T0` / `T1` / `T2` / `T3`)
- **Windows version**: (e.g. Windows 11 23H2)
- **Python version**: (`python --version`)
- **Hook engine**: Native C++20 (`quota_guard_fast.exe`) / Python fallback

## Reproduction Steps
1. ...
2. ...

## Expected vs Actual Behavior
- **Expected**:
- **Actual**:

## Diagnostics / Logs
Paste sanitized output from `installer/doctor.bat --deep`, `python -B tests/test_core_and_security.py`, or `installer/check_quota_audit.bat` (never include tokens, secrets, or personal paths).
