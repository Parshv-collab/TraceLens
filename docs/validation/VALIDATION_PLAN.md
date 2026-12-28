# TraceLens Validation Plan

## Protected Baselines
- `<Sprint>` (`7e26f8164aae195917b92ab9920795460e0f584d`, clean)
- `<Sprint_new>` (`8597fa818fd4bf1fe677a223698ee0aac301cfb8`, clean)

## System Under Test
- `<TraceLens-Platform>` installed in dedicated venv `.venv/bin/tracelens`

## Independent Real-World Lab
- `<TraceLens-RealWorld-Lab>` (OrderFlow) with dedicated `.venv`
- Three tiers: Small (~25 files, root), Medium (~50 files, `tiers/medium`), Large (~100 files, `tiers/large`)
- Blind validation against `GROUND_TRUTH_REGISTER.md` across all 7 capabilities, 11 CLI commands, security boundaries, and 3-tier performance benchmarks.
