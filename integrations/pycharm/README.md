# TraceLens PyCharm Integration

Offline-safe External Tools and Run Configurations for JetBrains PyCharm.

## Included Configurations

1. **TraceLens Investigate (Read-Only)**: `tracelens investigate <project> --read-only`
2. **TraceLens Predictive Impact**: `tracelens impact <project>`
3. **TraceLens PR Analyze**: `tracelens pr-analyze <project>`
4. **TraceLens Flakiness (Static AST)**: `tracelens flakiness <project> --static-only`
5. **TraceLens Dependency Intelligence**: `tracelens deps <project>`

All configurations default to AST-only, read-only, offline-safe analysis without executing target code or modifying the repository.

## Installation

### Option 1: External Tools
1. Copy `tracelens_external_tools.xml` to your PyCharm config `tools/TraceLens.xml` directory (or configure via **Settings -> Tools -> External Tools**).
2. Run any tool from **Tools -> External Tools -> TraceLens**.

### Option 2: Project Run Configurations
1. Copy `tracelens_run_config.xml` into `<project>/.idea/runConfigurations/TraceLens.xml` (or split per configuration inside `.run/`).
2. Ensure your PyCharm project interpreter has `tracelens-platform` installed (`pip install -e .`).
3. Select a TraceLens configuration in the Run/Debug dropdown and click **Run**.
