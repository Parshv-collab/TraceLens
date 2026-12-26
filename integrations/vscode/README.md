# TraceLens VS Code Extension

Offline-safe, read-only VS Code integration for TraceLens Program Behaviour Intelligence.

## Features

- **TraceLens: Run Read-Only Investigation** (`tracelens.investigate`)
  Invokes `tracelens investigate <workspace> --read-only --json` and publishes correlated findings and intent assessments to the **Problems** panel and **TraceLens Findings** TreeView.
- **TraceLens: Compute Predictive Change Impact** (`tracelens.impact`)
  Invokes `tracelens impact <workspace> --json` and ranks changed symbols by multi-signal risk tier.
- **TraceLens: Analyze PR / Branch Diff** (`tracelens.prAnalyze`)
  Invokes `tracelens pr-analyze <workspace> --json` combining investigation, predictive impact, and offline dependency intelligence.

## Security & Offline Guarantees

- Uses `child_process.execFile(..., { shell: false })` exclusively (never `exec` or shell interpolation).
- Runs read-only AST/solver/git analysis by default; never executes target repository code automatically.
- Validates workspace paths, revision refs, and file URIs against traversal and control characters.
- Includes `src/vscode_shim.d.ts` so TypeScript compilation succeeds offline without `@types/vscode`.

## Configuration

- `tracelens.executablePath`: Path to the `tracelens` CLI executable (default: `"tracelens"`).
- `tracelens.baseRevision`: Default base git revision (default: `"HEAD~1"`).
- `tracelens.headRevision`: Default head git revision (default: `"HEAD"`).
- `tracelens.srcDir`: Relative source directory inside the workspace (default: `"."`).

## Development & Verification

```bash
cd integrations/vscode
npm run typecheck
npm run compile
```
