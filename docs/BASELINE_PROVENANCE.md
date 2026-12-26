# Baseline Provenance

This unified platform (**TraceLens: Program Behaviour Intelligence**) was established in a separate workspace (`/home/parshv-chandaria/Documents/TraceLens-Platform`) while preserving both original baseline repositories unmodified:

- **TraceLens baseline**: `/home/parshv-chandaria/Documents/Sprint`
  - Branch/HEAD: `main` at `7e26f81` (*"Fixed the 4 bugs"*)
  - Counted LOC (`sprint_count.py`): `300 / 300`
  - Verified baseline tests: `85 passed, 4 subtests passed` (`pytest`, Python 3.14.4, Linux)

- **MutaSnap baseline**: `/home/parshv-chandaria/Documents/Sprint_new`
  - Branch/HEAD: `main` at `8597fa8` (*"Finalise MutaSnap submission"*)
  - Counted LOC (`sprint_count.py`): `300 / 300`
  - Verified baseline tests: `41 tests OK` (`unittest discover -s tests`, Python 3.14.4, Linux), plus `order_ledger` (`6 tests OK`) and `workflow_tracker` (`10 tests OK`)

Neither baseline directory was modified.
