"""Semantics-preserving AST normalization for validated pure expressions."""

from __future__ import annotations

import ast
import copy


def _is_guaranteed_bool(node: ast.AST) -> bool:
    """Return True if node always evaluates to a Python bool (never int/None)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return True
    if isinstance(node, ast.Compare):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("startswith", "endswith"):
            return True
    return False


def _is_exception_free_test(node: ast.AST) -> bool:
    """Return True if evaluating truthiness of node cannot raise any Python exception."""
    if isinstance(node, (ast.Name, ast.Constant)):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_exception_free_test(node.operand)
    if isinstance(node, ast.BoolOp):
        return all(_is_exception_free_test(v) for v in node.values)
    return False


class _Normalizer(ast.NodeTransformer):
    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        if len(node.ops) <= 1:
            return node
        # Sound only because grammar.py rejects calls, attributes, and side effects.
        parts: list[ast.expr] = []
        left = node.left
        for op, comp in zip(node.ops, node.comparators):
            parts.append(ast.Compare(left=copy.deepcopy(left), ops=[op], comparators=[copy.deepcopy(comp)]))
            left = comp
        return ast.BoolOp(op=ast.And(), values=parts)

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        self.generic_visit(node)
        flat: list[ast.expr] = []
        for v in node.values:
            if isinstance(v, ast.BoolOp) and type(v.op) is type(node.op):
                flat.extend(v.values)
            else:
                flat.append(v)
        node.values = flat
        return node

    def visit_IfExp(self, node: ast.IfExp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.test, ast.Constant) and isinstance(node.test.value, bool):
            return node.body if node.test.value else node.orelse
        if ast.dump(node.body) == ast.dump(node.orelse) and _is_exception_free_test(node.test):
            return node.body
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        self.generic_visit(node)
        if (
            isinstance(node.op, ast.Not)
            and isinstance(node.operand, ast.UnaryOp)
            and isinstance(node.operand.op, ast.Not)
            and _is_guaranteed_bool(node.operand.operand)
        ):
            # Only eliminate double negation when inner expr is already bool;
            # `not (not 5)` is True, not 5.
            return node.operand.operand
        return node


def normalize_expression(tree: ast.Expression) -> ast.Expression:
    """Return a deep-copied, semantics-preserving normalized AST."""
    cloned = copy.deepcopy(tree)
    normalized = _Normalizer().visit(cloned)
    ast.fix_missing_locations(normalized)
    return normalized  # type: ignore[return-value]
