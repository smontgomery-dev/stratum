# Recorded device output

Files under `recorded/` are real device outputs copied unchanged from two open-source projects, both licensed under Apache License 2.0:

- `ios/`, `aoss/` come from [ntc-templates](https://github.com/networktocode/ntc-templates) `tests/cisco_ios` and `tests/hp_procurve`.
- `nxos/`, `eos/`, `junos/` come from [NAPALM](https://github.com/napalm-automation/napalm) `test/*/mocked_data`.

They contain no Stratum data or customer data. `test_compat_matrix.py` replays them, and docs/compatibility-matrix.md says which results rest on them.
