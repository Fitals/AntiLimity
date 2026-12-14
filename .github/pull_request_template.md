## Summary
Describe the root cause addressed and the changes made.

## Verification Checklist
- [ ] `python -B scripts/check_repo_hygiene.py` passes (`rc=0`)
- [ ] `python -B tests/test_core_and_security.py` passes (`rc=0`)
- [ ] `python -B tests/test_v011_stress_and_gates.py` passes (`rc=0`)
- [ ] `python -B tests/test_v012_endurance_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip` passes (`rc=0`)
- [ ] `python -B tests/test_v013_admin_mode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip` passes (`rc=0`)
- [ ] `python -B tests/test_v014_ultracode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip` passes (`rc=0`)
- [ ] `python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.4.1-win64.zip` passes (`rc=0`)
- [ ] Zero binaries (`.exe`, `.pyd`, `vendor_py312/`), zero `__pycache__`, zero `payload/scripts/ace_cache/` DBs, and zero personal paths committed
- [ ] Encoding rules respected (UTF-8 BOM strictly on `.ps1` only; `0` BOM on all other text files including `.html`/`.css`/`.js`)
