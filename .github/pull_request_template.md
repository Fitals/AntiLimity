## Summary
Describe the root cause addressed and the changes made.

## Verification Checklist
- [ ] `python -B scripts/check_repo_hygiene.py` passes (`rc=0`)
- [ ] `python -B tests/test_core_and_security.py` passes (`rc=0`)
- [ ] `python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip` passes (`rc=0`)
- [ ] Zero binaries (`.exe`, `.pyd`, `vendor_py312/`), zero `__pycache__`, and zero personal paths committed
- [ ] Encoding rules respected (UTF-8 BOM strictly on `.ps1` only; `0` BOM on all other text files)
