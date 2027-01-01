"""Advisory static side-effect screening (non-security optimization only).

NOTE: AST screening can be bypassed by dynamic Python features and is NEVER a
security boundary. All Tier 2 arbitrary code execution MUST run inside OsSandbox.
For scoped and transitive analysis, prefer `tracelens.semantic.effect_scope`.
"""

from __future__ import annotations
