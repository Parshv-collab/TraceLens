"""Source and Change Intelligence (Area A)."""

from tracelens.source.ast_diff import (
    AstFileDiff,
    AstNodeEdit,
    diff_ast_sources,
    diff_source_trees,
)
from tracelens.source.cache import (
    discover_project_incremental,
    load_source_cache,
    save_source_cache,
)
from tracelens.source.discovery import (
    ROOT_SKIP,
    SKIP_DIRS,
    discover_project,
    extract_ast_spans,
    iter_project_python_files,
)
from tracelens.source.git_scope import (
    changed_lines,
    changed_renames,
    get_commit_metadata,
    get_file_at_revision,
    get_raw_diff,
    is_test_file,
    parse_diff,
    parse_diff_renames,
)
from tracelens.source.graph import (
    ChangeImpact,
    ProjectGraph,
    SymbolInfo,
    build_project_graph,
    compute_change_impact,
)

__all__ = [
    "SKIP_DIRS",
    "ROOT_SKIP",
    "discover_project",
    "extract_ast_spans",
    "iter_project_python_files",
    "changed_lines",
    "changed_renames",
    "get_commit_metadata",
    "get_file_at_revision",
    "get_raw_diff",
    "is_test_file",
    "parse_diff",
    "parse_diff_renames",
    "AstNodeEdit",
    "AstFileDiff",
    "diff_ast_sources",
    "diff_source_trees",
    "SymbolInfo",
    "ProjectGraph",
    "ChangeImpact",
    "build_project_graph",
    "compute_change_impact",
    "load_source_cache",
    "save_source_cache",
    "discover_project_incremental",
]
