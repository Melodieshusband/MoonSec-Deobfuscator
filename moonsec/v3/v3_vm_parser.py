import re
from dataclasses import dataclass
from typing import Any

KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while",
}

MULTI_OPS = [
    "...", "..=", "..", "==", "~=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "^=", "//="
]


@dataclass
class Token:
    kind: str
    value: str
    pos: int


def tokenize_lua(src: str, start: int = 0) -> list[Token]:
    tokens: list[Token] = []
    i = start
    n = len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "-" and i + 1 < n and src[i + 1] == "-":
            if i + 3 < n and src[i + 2 : i + 4] == "[[":
                end = src.find("]]", i + 4)
                i = n if end == -1 else end + 2
            else:
                end = src.find("\n", i + 2)
                i = n if end == -1 else end + 1
            continue
        if c in "'\"":
            quote = c
            j = i + 1
            buf = [c]
            while j < n:
                ch = src[j]
                buf.append(ch)
                if ch == "\\" and j + 1 < n:
                    j += 1
                    buf.append(src[j])
                elif ch == quote:
                    j += 1
                    break
                j += 1
            tokens.append(Token("STR", "".join(buf), i))
            i = j
            continue
        if c == "[" and i + 1 < n and src[i + 1] in "[=":
            eq = 0
            j = i + 1
            while j < n and src[j] == "=":
                eq += 1
                j += 1
            if j < n and src[j] == "[":
                close = "]" + ("=" * eq) + "]"
                end = src.find(close, j + 1)
                end_pos = n if end == -1 else end + len(close)
                tokens.append(Token("STR", src[i:end_pos], i))
                i = end_pos
                continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i
            if src[j : j + 2].lower() == "0x":
                j += 2
                while j < n and src[j] in "0123456789abcdefABCDEF_":
                    j += 1
            else:
                while j < n and (src[j].isdigit() or src[j] in ".eE"):
                    if src[j] in "eE" and j + 1 < n and src[j + 1] in "+-":
                        j += 2
                    else:
                        j += 1
            tokens.append(Token("NUM", src[i:j], i))
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            kind = "KW" if word in KEYWORDS else "ID"
            tokens.append(Token(kind, word, i))
            i = j
            continue
        matched = None
        for op in MULTI_OPS:
            if src.startswith(op, i):
                matched = op
                break
        if matched:
            tokens.append(Token("OP", matched, i))
            i += len(matched)
            continue
        tokens.append(Token("SYM", c, i))
        i += 1
    return tokens


def tokens_to_str(tokens: list[Token]) -> str:
    out = []
    for idx, t in enumerate(tokens):
        if idx > 0:
            prev = tokens[idx - 1]
            if prev.kind in ("KW", "ID", "NUM") and t.kind in ("KW", "ID", "NUM"):
                out.append(" ")
            elif prev.value in (",", ";"):
                out.append(" ")
        out.append(t.value)
    return "".join(out)


def find_v3_vm_loop(source: str, deser_start: int) -> tuple[list[Token], dict[str, str]]:
    m = re.search(
        r"while\s+(?:true|[A-Za-z_]\w*)\s+do\s+(?:if\s+[A-Za-z_]\w*\s*<\s*(?:-?\d+|-[A-Za-z_]\w*\.[A-Za-z_]\w*)\s+then\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\s*\+\s*(?:\d+|[A-Za-z_]\w*\.[A-Za-z_]\w*)\s+end\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]\s*;\s*([A-Za-z_]\w*)\s*=\s*\1\[",
        source[deser_start:],
    )
    if not m:
        raise ValueError("Could not find MoonSec V3 VM dispatch loop")

    inst_var = m.group(1)
    insts_var = m.group(2)
    pc_var = m.group(3)
    op_var = m.group(4)

    tokens = tokenize_lua(source, deser_start + m.start())
    stack: list[str] = []
    end_idx = None
    for idx, tok in enumerate(tokens):
        if tok.kind == "KW":
            if tok.value in ("while", "for"):
                stack.append("loop_hdr")
            elif tok.value in ("if", "function"):
                stack.append(tok.value)
            elif tok.value == "repeat":
                stack.append("repeat")
            elif tok.value == "until":
                if stack and stack[-1] == "repeat":
                    stack.pop()
            elif tok.value == "do":
                if stack and stack[-1] == "loop_hdr":
                    stack[-1] = "loop_body"
                else:
                    stack.append("do")
            elif tok.value == "end":
                if stack:
                    stack.pop()
                if not stack:
                    end_idx = idx
                    break
    if end_idx is None:
        raise ValueError("Unclosed MoonSec V3 VM dispatch loop")

    meta = {
        "inst_var": inst_var,
        "insts_var": insts_var,
        "pc_var": pc_var,
        "op_var": op_var,
        "vm_start": deser_start + m.start(),
    }
    return tokens[: end_idx + 1], meta


def eval_v3_const(tokens: list[Token], c_table: dict[str, Any]) -> int | None:
    if len(tokens) == 1 and tokens[0].kind == "NUM":
        v = tokens[0].value.replace("_", "")
        return int(v, 16) if v.lower().startswith("0x") else int(float(v))
    if len(tokens) == 2 and tokens[0].value == "-" and tokens[1].kind == "NUM":
        v = tokens[1].value.replace("_", "")
        return -(int(v, 16) if v.lower().startswith("0x") else int(float(v)))
    if len(tokens) == 3 and tokens[0].kind == "ID" and tokens[1].value == "." and tokens[2].kind == "ID":
        val = c_table.get(tokens[2].value)
        if isinstance(val, (int, float)):
            return int(val)
    return None


def parse_v3_cond(cond_tokens: list[Token], var_name: str, c_table: dict[str, Any]) -> tuple[str, int] | None:
    cmp_ops = {"<=", ">=", "<", ">", "==", "~="}
    cmp_idx = -1
    for i, t in enumerate(cond_tokens):
        if t.kind in ("OP", "SYM") and t.value in cmp_ops:
            cmp_idx = i
            break
    if cmp_idx == -1:
        return None
    lhs = cond_tokens[:cmp_idx]
    rhs = cond_tokens[cmp_idx + 1 :]
    cmp_op = cond_tokens[cmp_idx].value
    if len(lhs) == 1 and lhs[0].kind == "ID" and lhs[0].value == var_name:
        val = eval_v3_const(rhs, c_table)
        if val is not None:
            return cmp_op, val
    if len(rhs) == 1 and rhs[0].kind == "ID" and rhs[0].value == var_name:
        val = eval_v3_const(lhs, c_table)
        if val is not None:
            flip = {"<=": ">=", ">=": "<=", "<": ">", ">": "<", "==": "==", "~=": "~="}
            return flip[cmp_op], val
    return None


def find_block_end(tokens: list[Token], start: int) -> int:
    stack: list[str] = []
    for i in range(start, len(tokens)):
        t = tokens[i]
        if t.kind == "KW":
            if t.value in ("while", "for"):
                stack.append("loop_hdr")
            elif t.value in ("if", "function"):
                stack.append(t.value)
            elif t.value == "repeat":
                stack.append("repeat")
            elif t.value == "until":
                if stack and stack[-1] == "repeat":
                    stack.pop()
                if not stack:
                    j = i + 1
                    while j < len(tokens) and tokens[j].value != ";" and tokens[j].kind != "KW":
                        j += 1
                    return j - 1
            elif t.value == "do":
                if stack and stack[-1] == "loop_hdr":
                    stack[-1] = "loop_body"
                else:
                    stack.append("do")
            elif t.value == "end":
                if stack:
                    stack.pop()
                if not stack:
                    return i
    return len(tokens) - 1


def split_top_if(tokens: list[Token], start: int, end: int) -> tuple[list[Token], int, int, int, int] | None:
    if start >= end or tokens[start].kind != "KW" or tokens[start].value != "if":
        return None
    stack: list[str] = ["if"]
    then_idx = -1
    else_idx = -1
    end_idx = -1
    i = start + 1
    while i < end:
        t = tokens[i]
        if t.kind == "KW":
            if t.value in ("while", "for"):
                stack.append("loop_hdr")
            elif t.value in ("if", "function"):
                stack.append(t.value)
            elif t.value == "repeat":
                stack.append("repeat")
            elif t.value == "until":
                if stack and stack[-1] == "repeat":
                    stack.pop()
            elif t.value == "do":
                if stack and stack[-1] == "loop_hdr":
                    stack[-1] = "loop_body"
                else:
                    stack.append("do")
            elif t.value == "then" and len(stack) == 1 and then_idx == -1:
                then_idx = i
            elif t.value == "else" and len(stack) == 1 and else_idx == -1:
                else_idx = i
            elif t.value == "end":
                stack.pop()
                if not stack:
                    end_idx = i
                    break
        i += 1
    if then_idx == -1 or end_idx == -1:
        return None
    return tokens[start + 1 : then_idx], then_idx + 1, else_idx, end_idx, end_idx + 1


def unwrap_wrapper(tokens: list[Token], start: int, end: int, var_name: str, c_table: dict[str, Any]) -> tuple[int, int]:
    while start < end:
        t = tokens[start]
        if t.kind == "KW" and t.value == "repeat":
            end_rep = find_block_end(tokens, start)
            if end_rep <= end and tokens[start + 1].kind == "KW" and tokens[start + 1].value == "if":
                rep_depth = 0
                u_idx = start
                while u_idx <= end_rep:
                    if tokens[u_idx].kind == "KW" and tokens[u_idx].value == "repeat":
                        rep_depth += 1
                    elif tokens[u_idx].kind == "KW" and tokens[u_idx].value == "until":
                        rep_depth -= 1
                        if rep_depth == 0:
                            break
                    u_idx += 1
                return start + 1, u_idx
        if t.kind == "KW" and t.value == "for":
            do_idx = start + 1
            while do_idx < end and not (tokens[do_idx].kind == "KW" and tokens[do_idx].value == "do"):
                do_idx += 1
            end_for = find_block_end(tokens, start)
            if do_idx < end_for and do_idx + 1 < end_for and tokens[do_idx + 1].kind == "KW" and tokens[do_idx + 1].value == "if":
                if tokens[start + 1].value != var_name:
                    hdr_str = "".join(x.value for x in tokens[start + 1 : do_idx])
                    if "=0," not in hdr_str:
                        return do_idx + 1, end_for
        break
    return start, end


def walk_bst(
    tokens: list[Token],
    start: int,
    end: int,
    lo: int,
    hi: int,
    var_name: str,
    c_table: dict[str, Any],
    out_map: dict[int, list[Token]],
    skip_ops: set[int] | None = None,
) -> None:
    if skip_ops is None:
        skip_ops = set()
    while start < end and tokens[start].value == ";":
        start += 1
    while end > start and tokens[end - 1].value == ";":
        end -= 1
    if end > start and tokens[end - 1].kind == "KW" and tokens[end - 1].value == "break":
        end -= 1
    while end > start and tokens[end - 1].value == ";":
        end -= 1

    w_start, w_end = unwrap_wrapper(tokens, start, end, var_name, c_table)
    if w_start != start or w_end != end:
        start, end = w_start, w_end
        if end > start and tokens[end - 1].kind == "KW" and tokens[end - 1].value == "break":
            end -= 1

    sp = split_top_if(tokens, start, end)
    if sp is not None:
        cond_toks, t_start, else_idx, end_idx, _ = sp
        cond = parse_v3_cond(cond_toks, var_name, c_table)
        if cond is not None:
            cmp_op, val = cond
            t_end = else_idx if else_idx != -1 else end_idx
            f_start = else_idx + 1 if else_idx != -1 else end_idx + 1
            f_end = end_idx if else_idx != -1 else end

            t_skip = set(skip_ops)
            f_skip = set(skip_ops)
            if cmp_op == "<=":
                t_lo, t_hi = lo, min(hi, val)
                f_lo, f_hi = max(lo, val + 1), hi
            elif cmp_op == "<":
                t_lo, t_hi = lo, min(hi, val - 1)
                f_lo, f_hi = max(lo, val), hi
            elif cmp_op == ">=":
                t_lo, t_hi = max(lo, val), hi
                f_lo, f_hi = lo, min(hi, val - 1)
            elif cmp_op == ">":
                t_lo, t_hi = max(lo, val + 1), hi
                f_lo, f_hi = lo, min(hi, val)
            elif cmp_op == "==":
                t_lo, t_hi = val, val
                f_lo, f_hi = (lo + 1 if lo == val else lo), (hi - 1 if hi == val else hi)
                f_skip.add(val)
            elif cmp_op == "~=":
                if val < lo or val > hi:
                    t_lo, t_hi = lo, hi
                    f_lo, f_hi = 1, 0
                elif lo == val:
                    t_lo, t_hi = lo + 1, hi
                    f_lo, f_hi = val, val
                elif hi == val:
                    t_lo, t_hi = lo, hi - 1
                    f_lo, f_hi = val, val
                else:
                    t_lo, t_hi = lo, hi
                    f_lo, f_hi = val, val
                    t_skip.add(val)
            else:
                t_lo, t_hi = lo, hi
                f_lo, f_hi = lo, hi

            if t_lo <= t_hi:
                walk_bst(tokens, t_start, t_end, t_lo, t_hi, var_name, c_table, out_map, t_skip)
            if f_lo <= f_hi and f_start < f_end:
                walk_bst(tokens, f_start, f_end, f_lo, f_hi, var_name, c_table, out_map, f_skip)
            return

    body = tokens[start:end]
    while body and body[-1].value == ";":
        body.pop()
    if body and body[-1].kind == "KW" and body[-1].value == "break":
        body.pop()
    while body and body[-1].value == ";":
        body.pop()
    for op in range(lo, hi + 1):
        if op not in skip_ops:
            out_map[op] = body


def expand_state_machine_leaf(
    leaf_tokens: list[Token], meta: dict[str, str], c_table: dict[str, Any]
) -> list[list[Token]] | None:
    for i, t in enumerate(leaf_tokens):
        if t.kind == "KW" and t.value == "for":
            if i + 6 < len(leaf_tokens) and leaf_tokens[i + 1].kind == "ID" and leaf_tokens[i + 2].value == "=":
                s_var = leaf_tokens[i + 1].value
                comma_idx = i + 3
                while comma_idx < len(leaf_tokens) and leaf_tokens[comma_idx].value not in (",", "do"):
                    comma_idx += 1
                if comma_idx < len(leaf_tokens) and leaf_tokens[comma_idx].value == ",":
                    start_val = eval_v3_const(leaf_tokens[i + 3 : comma_idx], c_table)
                    do_idx = comma_idx + 1
                    while do_idx < len(leaf_tokens) and not (leaf_tokens[do_idx].kind == "KW" and leaf_tokens[do_idx].value == "do"):
                        do_idx += 1
                    limit_val = eval_v3_const(leaf_tokens[comma_idx + 1 : do_idx], c_table)
                    if start_val == 0 and limit_val is not None and 1 <= limit_val <= 30:
                        end_for = find_block_end(leaf_tokens, i)
                        states: dict[int, list[Token]] = {}
                        walk_bst(leaf_tokens, do_idx + 1, end_for, 0, limit_val, s_var, c_table, states)
                        if len(states) >= 2:
                            seq: list[list[Token]] = []
                            for st in sorted(states):
                                seq.append(states[st])
                            return seq
            break
    return None


def collapse_while_sm(sub_tokens: list[Token], c_table: dict[str, Any]) -> list[Token]:
    txt = tokens_to_str(sub_tokens)
    m = re.search(r"\b([A-Za-z_]\w*)\s*=\s*0\s*;\s*while\s+\1\s*>\s*-1\s+do\b", txt)
    if not m:
        return sub_tokens
    s_var = m.group(1)
    while_idx = -1
    for i, t in enumerate(sub_tokens):
        if t.kind == "KW" and t.value == "while" and i + 3 < len(sub_tokens) and sub_tokens[i + 1].value == s_var:
            while_idx = i
            break
    if while_idx == -1:
        return sub_tokens
    do_idx = while_idx + 1
    while do_idx < len(sub_tokens) and not (sub_tokens[do_idx].kind == "KW" and sub_tokens[do_idx].value == "do"):
        do_idx += 1
    end_w = find_block_end(sub_tokens, while_idx)
    if do_idx >= end_w:
        return sub_tokens
    states: dict[int, list[Token]] = {}
    walk_bst(sub_tokens, do_idx + 1, end_w, 0, 12, s_var, c_table, states)
    if not states:
        return sub_tokens

    env: dict[str, str] = {}
    action_stmt: str | None = None
    for st in sorted(states):
        st_str = tokens_to_str(states[st])
        for part in [p.strip() for p in st_str.split(";") if p.strip()]:
            if part.startswith(f"{s_var}="):
                continue
            am = re.match(r"^([A-Za-z_]\w*)\s*=\s*(.+)$", part)
            if am and "(" not in part and "[" not in part:
                lhs, rhs = am.group(1), am.group(2).strip()
                env[lhs] = env.get(rhs, rhs)
            elif am and "[" in am.group(2) and "(" not in part:
                lhs, rhs = am.group(1), am.group(2).strip()
                for k, v in env.items():
                    rhs = re.sub(r"\b" + re.escape(k) + r"\b", v, rhs)
                env[lhs] = rhs
            else:
                stmt = part
                for k, v in env.items():
                    stmt = re.sub(r"\b" + re.escape(k) + r"\b", v, stmt)
                action_stmt = stmt
    if action_stmt is None:
        return sub_tokens
    return tokenize_lua(action_stmt)


def extract_v3_handlers(
    source: str, deser_start: int, c_table: dict[str, Any], max_op: int
) -> tuple[dict[int, list[list[Token]]], dict[str, str]]:
    tokens, meta = find_v3_vm_loop(source, deser_start)
    op_var = meta["op_var"]

    first_if = -1
    for i, t in enumerate(tokens):
        if t.kind == "KW" and t.value == "if":
            if first_if == -1:
                first_if = i
            else:
                if i + 3 < len(tokens) and (tokens[i + 1].value == op_var or tokens[i + 3].value == op_var):
                    first_if = i
                    break

    raw_handlers: dict[int, list[Token]] = {}
    walk_bst(tokens, first_if, len(tokens) - 1, 0, max_op, op_var, c_table, raw_handlers)

    handlers: dict[int, list[list[Token]]] = {}
    for op_id, h_toks in raw_handlers.items():
        sm = expand_state_machine_leaf(h_toks, meta, c_table)
        if sm is not None:
            handlers[op_id] = [collapse_while_sm(st, c_table) for st in sm]
        else:
            handlers[op_id] = [collapse_while_sm(h_toks, c_table)]

    return handlers, meta
