"""Typed, bounded state-snapshot encoder and delta formatters for D2 stateful execution."""

from __future__ import annotations

from typing import Any

from tracelens.impact.propagation_compare import format_typed_data

# Shared stdlib-only snippet injected inside OsSandbox workers. Never invokes custom __repr__().
STATE_SNAPSHOT_WORKER_SRC = r"""
def _ss_canon_key(item):
    return json.dumps(item, sort_keys=True, separators=(',', ':'))

def _ss_encode(val, depth=0, seen=None, max_depth=16, max_items=64):
    if seen is None:
        seen = set()
    if depth > max_depth:
        return {'serializable': False, 'incomplete': True, 'reason': 'max_depth_exceeded', 'value_type': type(val).__qualname__}
    if val is None:
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'none'}}
    t = type(val)
    if t is bool:
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'bool', 'v': val}}
    if t is int:
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'int', 'v': str(val)}}
    if t is float:
        if math.isnan(val):
            return {'serializable': True, 'incomplete': False, 'data': {'t': 'float_nan'}}
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'float_bits', 'v': struct.pack('!d', val).hex()}}
    if t is str:
        if len(val) > 4096:
            return {'serializable': False, 'incomplete': True, 'reason': 'str_truncated', 'value_type': 'str'}
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'str', 'v': val}}
    if t is bytes:
        if len(val) > 4096:
            return {'serializable': False, 'incomplete': True, 'reason': 'bytes_truncated', 'value_type': 'bytes'}
        return {'serializable': True, 'incomplete': False, 'data': {'t': 'bytes', 'v': val.hex()}}
    if t in (list, tuple, set, frozenset, dict):
        vid = id(val)
        if vid in seen:
            return {'serializable': False, 'incomplete': True, 'reason': 'cyclic_container', 'value_type': t.__qualname__}
        seen.add(vid)
        try:
            if t in (list, tuple):
                if len(val) > max_items:
                    return {'serializable': False, 'incomplete': True, 'reason': 'item_cap_exceeded', 'value_type': t.__qualname__}
                items = []
                for x in val:
                    sub = _ss_encode(x, depth + 1, seen, max_depth, max_items)
                    if not sub['serializable']:
                        return sub
                    items.append(sub['data'])
                return {'serializable': True, 'incomplete': False, 'data': {'t': 'list' if t is list else 'tuple', 'v': items}}
            if t in (set, frozenset):
                if len(val) > max_items:
                    return {'serializable': False, 'incomplete': True, 'reason': 'item_cap_exceeded', 'value_type': t.__qualname__}
                items = []
                for x in val:
                    sub = _ss_encode(x, depth + 1, seen, max_depth, max_items)
                    if not sub['serializable']:
                        return sub
                    items.append(sub['data'])
                items.sort(key=_ss_canon_key)
                return {'serializable': True, 'incomplete': False, 'data': {'t': 'set' if t is set else 'frozenset', 'v': items}}
            if len(val) > max_items:
                return {'serializable': False, 'incomplete': True, 'reason': 'item_cap_exceeded', 'value_type': 'dict'}
            pairs = []
            for k, v in val.items():
                ek = _ss_encode(k, depth + 1, seen, max_depth, max_items)
                if not ek['serializable']:
                    return ek
                ev = _ss_encode(v, depth + 1, seen, max_depth, max_items)
                if not ev['serializable']:
                    return ev
                pairs.append([ek['data'], ev['data']])
            pairs.sort(key=_ss_canon_key)
            return {'serializable': True, 'incomplete': False, 'data': {'t': 'dict', 'v': pairs}}
        finally:
            seen.remove(vid)
    mod = getattr(t, '__module__', '') or ''
    qname = f'{mod}.{t.__qualname__}' if mod else t.__qualname__
    return {'serializable': False, 'incomplete': True, 'reason': 'unsupported_type', 'value_type': qname}

def _ss_snapshot_mapping(raw_map, max_items=64):
    out = {}
    incomplete = []
    for k in sorted(raw_map.keys(), key=str):
        sk = str(k)
        enc = _ss_encode(raw_map[k], max_items=max_items)
        if enc['serializable']:
            out[sk] = enc['data']
        else:
            incomplete.append({'key': sk, 'reason': enc.get('reason', 'unsupported'), 'type': enc.get('value_type', 'object')})
    return out, incomplete

def _ss_snapshot_instance(obj, max_items=64):
    if obj is None:
        return {}, []
    try:
        raw_d = object.__getattribute__(obj, '__dict__')
    except AttributeError:
        return {}, []
    if not isinstance(raw_d, dict):
        return {}, [{'key': '__dict__', 'reason': 'non_dict', 'type': type(raw_d).__qualname__}]
    safe_raw = {k: v for k, v in raw_d.items() if isinstance(k, str) and not k.startswith('__')}
    return _ss_snapshot_mapping(safe_raw, max_items=max_items)

_SS_TRACKED_TYPES = (bool, int, float, str, bytes, list, tuple, set, frozenset, dict)

def _ss_capture_globals(mod, max_items=64):
    if mod is None or not hasattr(mod, '__dict__'):
        return {}, []
    raw = {}
    for k, v in mod.__dict__.items():
        if not isinstance(k, str) or k.startswith('__'):
            continue
        if v is None or isinstance(v, _SS_TRACKED_TYPES):
            raw[k] = v
    return _ss_snapshot_mapping(raw, max_items=max_items)

def _ss_diff_maps(before_snap, after_snap, before_inc, after_inc):
    b_map = before_snap or {}
    a_map = after_snap or {}
    changed = {}
    for k in sorted(set(b_map) | set(a_map)):
        bv = b_map.get(k)
        av = a_map.get(k)
        if json.dumps(bv, sort_keys=True) != json.dumps(av, sort_keys=True):
            changed[k] = av
    inc_keys = sorted({str(x.get('key', '')) for x in (*(before_inc or ()), *(after_inc or ()))})
    return changed, inc_keys
"""


def format_typed_snapshot(enc_data: dict[str, Any] | None) -> str:
    """Format a bounded snapshot data payload using canonical typed formatting (never repr)."""
    return format_typed_data(enc_data)


def summarize_state_changes(outcome: dict[str, Any]) -> list[str]:
    """Produce concise deterministic descriptions of mutated args, self state, globals, and warnings."""
    notes: list[str] = []
    mut_args = outcome.get("mutated_args") or {}
    if isinstance(mut_args, dict) and mut_args:
        rendered = ", ".join(f"{k}={format_typed_data(v)}" for k, v in sorted(mut_args.items()))
        notes.append(f"mutated_args({rendered})")
    self_diff = outcome.get("self_state_diff") or {}
    if isinstance(self_diff, dict) and self_diff:
        rendered = ", ".join(f"self.{k}={format_typed_data(v)}" for k, v in sorted(self_diff.items()))
        notes.append(f"self_state({rendered})")
    glob_diff = outcome.get("global_state_diff") or {}
    if isinstance(glob_diff, dict) and glob_diff:
        rendered = ", ".join(f"{k}={format_typed_data(v)}" for k, v in sorted(glob_diff.items()))
        notes.append(f"global_state({rendered})")
    warns = outcome.get("warnings") or ()
    if warns:
        rendered = "; ".join(f"{w[0]}:{w[1]}" for w in warns if isinstance(w, (list, tuple)) and len(w) >= 2)
        if rendered:
            notes.append(f"warnings({rendered})")
    return notes


def is_outcome_snapshot_incomplete(outcome: dict[str, Any]) -> bool:
    """Return True if return encoding or any tracked state channel hit a serialization/cycle bound."""
    if outcome.get("ok") and outcome.get("serializable") is False:
        return True
    return bool(outcome.get("state_incomplete"))
