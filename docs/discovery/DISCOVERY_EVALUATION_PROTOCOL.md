# TraceLens — Independent Open-Ended Discovery Evaluation Protocol

**Purpose:** Evaluate TraceLens's ability to independently discover genuine behavioural bugs on **unfamiliar Python repositories** without overfitting to prior benchmarks, leaking ground truth to development, or inflating scores via abstention conflation.

---

## 1. Strict Benchmark Hygiene & Disjoint Repository Policy

### Existing Benchmarks Frozen & Excluded
All Stage 6 / 6B / 6C / 6D benchmark repositories and synthetic fixtures **MUST NOT BE REUSED** in the Open-Ended Discovery benchmark splits:
- **Excluded external OSS repos observed in `benchmarks/stage6*/dataset.py`:** `bottle`, `click`, `itsdangerous`, `markupsafe`, `more-itertools`, `packaging`, `pluggy`, `python-tabulate`, `sqlparse`, `tomli`.
- **Excluded synthetic fixtures:** `diff_equiv_clamp`, `diff_equiv_sum`, `diff_neg_zero`, `diff_price_tier`, `diff_property_box`, `diff_trim_token`.
- **Stage 6D rule:** Remains untouched exclusively as a backward regression smoke check, never used as a development tuning target.

---

## 2. Three-Split Leakage-Free Structure

| Split | Visibility During Implementation | Role & Governance |
|---|---|---|
| **Discovery-Dev** (`8` cases) | Visible for failure diagnosis & regression tests | Unfamiliar repos / curated multi-file commit pairs spanning methods, constants, state mutation, and zero-test scenarios. |
| **Discovery-Val** (`8` cases) | Executed only at Phase milestones (no case-specific tuning) | Measures out-of-sample generalisation of new capabilities and guards false-positive creep on non-regressions. |
| **Discovery-HeldOut** (`10+` cases) | **SEALED — metadata & ground-truth labels inaccessible until implementation freezes** | Sourced from freshly sampled historical bug-fix commits + verified non-regressions in completely separate PyPI/OSS repositories; evaluated once post-freeze by an independent audit script/reviewer. |

**Data-Isolation Protocol for Held-Out Cases:**
1. Ground-truth manifests (`labels`, `fix_notes`, `expected_root_symbol`) reside outside `src/` and outside agent prompt inputs during engineering; TraceLens receives only `(repo_snapshot_dir, base_rev, head_rev)` — **with repository test directories either hidden or explicitly excluded during zero-test runs** where required by case protocol.
2. TraceLens outputs are scored automatically against frozen historical facts; manual overrides require independent inspection artifacts with commit/Python-behavior proof.

---

## 3. Mandatory Discovery Challenge Matrix

Every evaluation split (**Dev**, **Val**, and **HeldOut**) must include verified representation across all eight challenge dimensions rather than clustering on pure top-level arithmetic bugs:

| Category Code | Scenario Description | Positive (Real Defect) Target | Negative / Control Target |
|---|---|---|---|
| **DC-1: Cross-Module & Package Imports** | Bug requires resolving sibling imports (`from .core import ...`) and downstream helper changes | Unchanged caller/helper mismatch across files | Pure cross-file refactor (`EQUIVALENT` / no divergence) |
| **DC-2: Zero-Test / Stripped-Test Discovery** | Target repo has no tests covering changed code (tests omitted from visibility) | Confirmed unhandled crash on valid inputs or contract violation | Intentional refactor with zero diff or uncorroborated intentional shift |
| **DC-3: Unchanged Callers & Constants** | Changed module constant, default arg, or helper breaks unchanged caller in another module | Propagated caller divergence grouped to single causal constant/helper | Constant tweak isolated by guard / unreached in caller |
| **DC-4: Stateful Objects & In-Place Mutations** | Non-zero-arg `__init__` classes, mutated kwargs, `self.__dict__` or call-order corruption | Stateful arg/attribute/order divergence reproduced on hydrated instance | State-preserving cleanup / identical state transitions |
| **DC-5: Decorators, Async & Generators** | `@property`, `@classmethod`, custom wrapper decorator, `async def`, generator slicing | Broken async/decorator/yield path discovered inside `OsSandbox` | Equivalent wrapper/async refactor |
| **DC-6: Dynamic Introspection in Package** | Module uses `importlib.metadata`, `getattr`, dispatch dicts inside pure package | Real bug detected dynamically while preserving uncertainty note | Matching outputs marked `UNKNOWN` (NOT false `EQUIVALENT`) |
| **DC-7: Error Handling & Validation Intent** | Regression in exception behavior vs intentional input-validation tightening | Regression (`old` valid -> `new` internal crash) or lost guard | Intentional documented validation (`ValueError` on bad input) MUST NOT trigger FP |
| **DC-8: Honest Abstention (`UNSUPPORTED` / `UNKNOWN`)** | External network/C-extension dependency, OS resource edge, or ambiguous domain | N/A (abstention expected) | **Correctness check:** Engine MUST report `UNKNOWN`/`UNSUPPORTED` (never fabricate `PROVEN` or `confirmed_regression`) |

---

## 4. Candidate Fresh OSS Repository Pools (Zero Stage 6 Overlap)

Subject to license & clean-clone checks during Phase 2 dataset construction (selecting completely independent projects from diverse domains):
- **Structured Parsing / Config / Serialization:** `pyyaml`, `jmespath`, `defusedxml`, `configupdater`, `charset-normalizer`
- **Data Validation / Schemas / Dates:** `python-dateutil`, `croniter`, `attrs`, `cerberus`, `marshmallow`
- **Templating / Text / URL / CLI Utilities:** `bleach`, `furl`, `humanize`, `rich` (pure helpers), `typer` (pure utilities)
- **Async / Graph / Concurrency Primitives:** `tenacity`, `cachetools`, `networkx` (small graph algorithms), `aiofiles` (mock-free pure helpers)

Each selected commit must pass independent baseline verification:
1. Pre-fix checkout demonstrates the documented behavioural bug in Python independently of TraceLens.
2. Post-fix checkout (or clean refactor commit) resolves/preserves behaviour cleanly.
3. Exact `base_rev`, `head_rev`, reproduction script (external to TraceLens), and classification rationale are archived in the frozen protocol before any held-out run.

---

## 5. Metrics & Anti-Inflation Scoring Rules

Reports must NEVER collapse metrics into a single headline percentage or claim `N/N` pass merely because the engine emitted JSON without crashing:

1. **Bug-Discovery Confusion Matrix (Evaluated Strictly on Verdict + Causal Attribution):**
   - **True Positive (TP):** Real defect identified as `confirmed_regression` (or high-priority actionable divergence matching target causal symbol + valid reproducing witness). Must report **both** strict `confirmed_regression` recall and actionable-divergence recall separately!
   - **False Positive (FP):** Clean refactor or intentional change misclassified as `confirmed_regression`.
   - **Abstentions (`UNKNOWN` / `UNSUPPORTED`) Accounted Explicitly:**
     - Abstaining on a real in-scope bug counts against recall (missed bug / **abstained on positive**).
     - Abstaining on an out-of-scope `DC-8` case counts as **correct abstention** (`abstention_precision`).
     - Abstaining on an ordinary non-regression MUST be reported distinctly from True Negatives (`equivalent_refactor` / `intentional_change`), NEVER quietly credited as verified TN equivalence!
2. **Evidence & Reproducer Quality Metrics:**
   - **Reproducer Execution & Validity Rate:** Fraction of claimed divergences whose generated reproducer actually executes cleanly in a fresh isolated environment and exhibits `old != new`.
   - **Root-Cause Localization Accuracy:** Whether the primary reported root symbol matches the actual defective edit (and avoids splitting one bug across unrelated noise).
   - **Epistemic Soundness Violations:** Count of invalid `PROVEN` claims, false `EQUIVALENT` claims, or unverified `confirmed_regression` labels lacking expectation evidence — target **strictly `0`**.
3. **Operational Cost & Determinism:**
   - Per-case median & P95 wall-clock runtime (`s`), timeout count, memory/budget-exhausted count, and repeat-run output determinism on frozen seeds.
