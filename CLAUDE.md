# Stratum handoff

Follow [AGENTS.md](AGENTS.md) for shared development and safety rules. After fetching, run `python handoff.py --since <last-reviewed-commit>` or omit the option on first use. It reads the shared log and shows active branch tips, overlapping SQL numbers, outstanding work and the next checkpoint. Read the relevant delta and the short **Next** and **Watch** bullets before editing. No chat transcript is required.

Keep [CHANGELOG-AGENTS.md](CHANGELOG-AGENTS.md) as the single record. Put your own dated entry at the top with the same fields. Separate outstanding tasks from completed work. Coordinate changes to the same files before merging. Never copy credentials, full configurations or raw device output into the log.
