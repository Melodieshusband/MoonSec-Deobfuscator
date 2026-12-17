import re
from dataclasses import dataclass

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


def find_vm_loop_tokens(source: str) -> tuple[list[Token], str, str, str, str]:
    m = re.search(
        r"while\s+true\s+do\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]\s*;\s*([A-Za-z_]\w*)\s*=\s*\1\[",
        source,
    )
    if not m:
        raise ValueError("Could not find VM dispatch loop")
    inst_var = m.group(1)
    insts_var = m.group(2)
    pc_var = m.group(3)
    op_var = m.group(4)

    tokens = tokenize_lua(source, m.start())
    stack: list[str] = []
    end_idx = None
    for idx, tok in enumerate(tokens):
        if tok.kind == "KW":
            if tok.value in ("while", "for"):
                stack.append("loop_hdr")
            elif tok.value in ("if", "function"):
                stack.append(tok.value)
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
        raise ValueError("Unclosed VM dispatch loop")
    return tokens[: end_idx + 1], inst_var, insts_var, pc_var, op_var


def lua_str_byte_len(raw: str) -> int:
    if raw.startswith("["):
        eq = 0
        i = 1
        while i < len(raw) and raw[i] == "=":
            eq += 1
            i += 1
        inner = raw[i + 1 : -(eq + 2)]
        if inner.startswith("\r\n"):
            inner = inner[2:]
        elif inner.startswith("\n"):
            inner = inner[1:]
        return len(inner.encode("utf-8", errors="replace"))
    inner = raw[1:-1]
    cnt = 0
    i = 0
    n = len(inner)
    while i < n:
        if inner[i] == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt == "x" and i + 3 < n:
                i += 4
            elif nxt.isdigit():
                j = i + 1
                while j < n and j < i + 4 and inner[j].isdigit():
                    j += 1
                i = j
            elif nxt == "z":
                i += 2
                while i < n and inner[i] in " \t\r\n":
                    i += 1
                continue
            else:
                i += 2
            cnt += 1
        else:
            cnt += len(inner[i].encode("utf-8", errors="replace"))
            i += 1
    return cnt


def eval_inline_func(tokens: list[Token], i: int) -> tuple[int | None, int]:
    n = len(tokens)
    if i + 2 >= n or tokens[i].value != "(" or tokens[i + 1].kind != "KW" or tokens[i + 1].value != "function":
        return None, i
    depth = 0
    end_fn = -1
    j = i + 1
    while j < n:
        if tokens[j].kind == "KW" and tokens[j].value in ("function", "if", "while", "for", "do"):
            if not (tokens[j].value == "do" and j > 0 and tokens[j - 1].kind == "KW" and tokens[j - 1].value in ("while", "for")):
                depth += 1
        elif tokens[j].kind == "KW" and tokens[j].value == "end":
            depth -= 1
            if depth == 0:
                end_fn = j
                break
        j += 1
    if end_fn == -1 or end_fn + 3 >= n or tokens[end_fn + 1].value != ")" or tokens[end_fn + 2].value != "(" or tokens[end_fn + 3].value != ")":
        return None, i
    body_str = "".join(t.value for t in tokens[i + 1 : end_fn + 1])
    if "return{" in body_str:
        return 1, end_fn + 4
    m = re.search(r"find\((['\"])(.+?)\1\)", body_str)
    m_str = re.search(r"\((['\"])(.+?)\1\):find", body_str)
    if m and m_str:
        haystack = m_str.group(2)
        needle = m.group(2)
        if needle.startswith("\\") and needle[1:].isdigit():
            needle = chr(int(needle[1:]))
        return (1 if needle in haystack else 0), end_fn + 4
    return None, i


def eval_table_len(tokens: list[Token], i: int) -> tuple[int | None, int]:
    n = len(tokens)
    if i >= n or tokens[i].value != "{":
        return None, i
    depth = 0
    count = 0
    has_elem = False
    j = i
    while j < n:
        v = tokens[j].value
        if v in ("{", "("):
            if depth == 1:
                has_elem = True
            depth += 1
        elif v in ("}", ")"):
            depth -= 1
            if depth == 0:
                if has_elem:
                    count += 1
                return count, j + 1
        elif depth == 1 and v in (",", ";"):
            if has_elem:
                count += 1
                has_elem = False
        elif depth == 1:
            has_elem = True
        j += 1
    return None, i


def eval_const_expr(tokens: list[Token], nums: dict[str, int | float]) -> float | int | None:
    parts = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.value == "#" and i + 1 < n and tokens[i + 1].kind == "STR":
            parts.append(str(lua_str_byte_len(tokens[i + 1].value)))
            i += 2
            continue
        if tok.value == "#" and i + 1 < n and tokens[i + 1].value == "{":
            tlen, nxt_i = eval_table_len(tokens, i + 1)
            if tlen is None:
                return None
            parts.append(str(tlen))
            i = nxt_i
            continue
        if tok.value == "(" and i + 1 < n and tokens[i + 1].kind == "KW" and tokens[i + 1].value == "function":
            fval, nxt_i = eval_inline_func(tokens, i)
            if fval is None:
                return None
            parts.append(str(fval))
            i = nxt_i
            continue
        if tok.kind == "NUM":
            v = tok.value.replace("_", "")
            if v.lower().startswith("0x"):
                parts.append(str(int(v, 16)))
            else:
                parts.append(v)
        elif tok.kind == "ID":
            if tok.value in nums:
                parts.append(str(nums[tok.value]))
            else:
                return None
        elif tok.kind in ("OP", "SYM") and tok.value in ("+", "-", "*", "/", "%", "^", "(", ")"):
            parts.append("**" if tok.value == "^" else tok.value)
        else:
            return None
        i += 1
    expr = " ".join(parts)
    try:
        val = eval(expr, {"__builtins__": {}}, {})
        if isinstance(val, float) and val.is_integer():
            return int(val)
        return val
    except Exception:
        return None


def find_matching_do_end(tokens: list[Token], while_idx: int) -> tuple[int, int]:
    stack: list[str] = []
    do_idx = -1
    for i in range(while_idx, len(tokens)):
        t = tokens[i]
        if t.kind == "KW":
            if t.value in ("while", "for"):
                stack.append("loop_hdr")
            elif t.value in ("if", "function"):
                stack.append(t.value)
            elif t.value == "do":
                if stack and stack[-1] == "loop_hdr":
                    stack[-1] = "loop_body"
                    if len(stack) == 1 and do_idx == -1:
                        do_idx = i
                else:
                    stack.append("do")
            elif t.value == "end":
                if stack:
                    stack.pop()
                if not stack:
                    return do_idx, i
    raise ValueError("Unclosed while block")


def parse_condition(cond_tokens: list[Token], op_var: str, nums: dict[str, int | float]) -> tuple[str, int] | None:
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

    if len(lhs) == 1 and lhs[0].kind == "ID" and lhs[0].value == op_var:
        val = eval_const_expr(rhs, nums)
        if val is None:
            return None
        return cmp_op, int(round(val))
    if len(rhs) == 1 and rhs[0].kind == "ID" and rhs[0].value == op_var:
        val = eval_const_expr(lhs, nums)
        if val is None:
            return None
        flip = {"<=": ">=", ">=": "<=", "<": ">", ">": "<", "==": "==", "~=": "~="}
        return flip[cmp_op], int(round(val))
    return None


def is_bst_node(tokens: list[Token], start: int, end: int) -> tuple[int, int, int, int, int] | None:
    i = start
    if i + 4 >= end:
        return None
    if not (tokens[i].kind == "ID" and tokens[i + 1].value == "="):
        return None
    j = i + 2
    while j < end and tokens[j].kind != "KW":
        j += 1
    if j >= end or tokens[j].value != "while":
        return None
    do1, end1 = find_matching_do_end(tokens, j)
    if end1 + 1 >= end or not (tokens[end1 + 1].kind == "KW" and tokens[end1 + 1].value == "while"):
        return None
    do2, end2 = find_matching_do_end(tokens, end1 + 1)
    return j, do1, end1, do2, end2


def strip_bst_boilerplate(tokens: list[Token], start: int, end: int) -> list[Token]:
    i = start
    if (
        i + 3 < end
        and tokens[i].kind == "ID"
        and tokens[i + 1].value == "-="
        and tokens[i + 2].kind == "ID"
        and tokens[i + 2].value == tokens[i].value
    ):
        i += 3
    elif (
        i + 4 < end
        and tokens[i].kind == "ID"
        and tokens[i + 1].value == "="
        and tokens[i + 2].value == "-"
        and tokens[i + 3].kind == "ID"
        and tokens[i + 3].value == tokens[i].value
    ):
        i += 4
    j = end
    while j > i and tokens[j - 1].value == ";":
        j -= 1
    if j > i and tokens[j - 1].kind == "KW" and tokens[j - 1].value == "break":
        j -= 1
    while j > i and tokens[j - 1].value == ";":
        j -= 1
    return tokens[i:j]


def extract_opcode_handlers(
    source: str, nums: dict[str, int | float], max_op: int = 256
) -> tuple[dict[int, list[Token]], dict[str, str]]:
    tokens, inst_var, insts_var, pc_var, op_var = find_vm_loop_tokens(source)
    body_start = 0
    for idx, t in enumerate(tokens):
        if t.kind == "KW" and t.value == "do":
            body_start = idx + 1
            break
    i = body_start
    while i < len(tokens):
        if tokens[i].kind == "ID" and tokens[i + 1].value == "=":
            if is_bst_node(tokens, i, len(tokens) - 1):
                break
        i += 1

    handlers: dict[int, list[Token]] = {}

    def walk(start: int, end: int, lo: int, hi: int) -> None:
        node = is_bst_node(tokens, start, end)
        if not node:
            body = strip_bst_boilerplate(tokens, start, end)
            for op in range(lo, hi + 1):
                handlers[op] = body
            return
        w1, do1, end1, do2, end2 = node
        cond = parse_condition(tokens[w1 + 1 : do1], op_var, nums)
        if cond is None:
            body = strip_bst_boilerplate(tokens, start, end)
            for op in range(lo, hi + 1):
                handlers[op] = body
            return
        cmp_op, val = cond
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
            f_lo, f_hi = lo, hi
        else:
            t_lo, t_hi = lo, hi
            f_lo, f_hi = lo, hi

        t_start = do1 + 1
        if (
            t_start + 3 < end1
            and tokens[t_start].kind == "ID"
            and tokens[t_start + 1].value == "-="
        ):
            t_start += 3
        elif (
            t_start + 4 < end1
            and tokens[t_start].kind == "ID"
            and tokens[t_start + 1].value == "="
            and tokens[t_start + 2].value == "-"
            and tokens[t_start + 3].kind == "ID"
            and tokens[t_start + 3].value == tokens[t_start].value
        ):
            t_start += 4
        t_end = end1
        if t_end > t_start and tokens[t_end - 1].value == ";":
            t_end -= 1
        if t_end > t_start and tokens[t_end - 1].kind == "KW" and tokens[t_end - 1].value == "break":
            t_end -= 1

        f_start = do2 + 1
        f_end = end2
        if f_end > f_start and tokens[f_end - 1].value == ";":
            f_end -= 1
        if f_end > f_start and tokens[f_end - 1].kind == "KW" and tokens[f_end - 1].value == "break":
            f_end -= 1

        if t_lo <= t_hi:
            walk(t_start, t_end, t_lo, t_hi)
        if f_lo <= f_hi:
            walk(f_start, f_end, f_lo, f_hi)

    body_end = len(tokens) - 1
    walk(i, body_end, 0, max_op)

    meta = {
        "inst_var": inst_var,
        "insts_var": insts_var,
        "pc_var": pc_var,
        "op_var": op_var,
    }
    return handlers, meta


def tokens_to_str(tokens: list[Token]) -> str:
    out = []
    for idx, t in enumerate(tokens):
        if idx > 0:
            prev = tokens[idx - 1]
            if (prev.kind in ("KW", "ID", "NUM") and t.kind in ("KW", "ID", "NUM")):
                out.append(" ")
            elif prev.value == "," or prev.value == ";":
                out.append(" ")
        out.append(t.value)
    return "".join(out)
