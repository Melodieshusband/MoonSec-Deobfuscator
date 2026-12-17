import re
from dataclasses import dataclass, field
from typing import Any
from .vm_parser import Token, tokens_to_str
from ..lua_decompiler import decompile_ir_to_lua

LUA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while",
}


@dataclass
class VMContext:
    inst_var: str
    insts_var: str
    pc_var: str
    op_var: str
    reg_var: str
    upval_var: str
    env_var: str
    protos_var: str
    top_var: str
    vararg_var: str
    vararg_len_var: str
    unpack_var: str
    wrap_var: str
    nums: dict[str, int | float]
    field_map: dict[str, str] = field(default_factory=dict)


def detect_vm_context(source: str, meta: dict[str, str], nums: dict[str, int | float]) -> VMContext:
    m = re.search(
        r"local\s+function\s+"
        + re.escape(meta.get("vm_fn", ""))
        + r"\(([A-Za-z_]\w*),([A-Za-z_]\w*),([A-Za-z_]\w*)\)",
        source,
    )
    if not m:
        m = re.search(
            r"local\s+function\s+[A-Za-z_]\w*\(([A-Za-z_]\w*),([A-Za-z_]\w*),([A-Za-z_]\w*)\)\s*local\s+[A-Za-z_]\w*=e\[",
            source,
        )
    if not m:
        m = re.search(
            r"local\s+function\s+[A-Za-z_]\w*\(([A-Za-z_]\w*),([A-Za-z_]\w*),([A-Za-z_]\w*)\)",
            source[source.find("local function", source.find("_msec")) + 10 :],
        )

    upval_var = m.group(2) if m else "S"
    env_var = m.group(3) if m else "u"

    vm_start = source.find("return(function(...)")
    if vm_start == -1:
        vm_start = source.find("return (function(...)")
    loop_idx = source.find("while true do", vm_start if vm_start != -1 else 0)
    vm_hdr = source[vm_start:loop_idx] if (vm_start != -1 and loop_idx != -1) else (source[vm_start : vm_start + 1200] if vm_start != -1 else "")

    loop_slice = source[loop_idx : loop_idx + 25000] if loop_idx != -1 else ""

    reg_candidates = re.findall(
        r"\b([A-Za-z_]\w*)\s*\[\s*" + re.escape(meta["inst_var"]) + r"\s*\[",
        loop_slice,
    )
    reg_counts: dict[str, int] = {}
    excluded_reg = {env_var, upval_var, meta["insts_var"], meta["inst_var"], meta["pc_var"], meta["op_var"]}
    for rc in reg_candidates:
        if rc not in excluded_reg and rc not in LUA_KEYWORDS:
            reg_counts[rc] = reg_counts.get(rc, 0) + 1
    if reg_counts:
        reg_var = max(reg_counts, key=lambda k: reg_counts[k])
    else:
        reg_m = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*\{\s*\}", vm_hdr)
        reg_var = reg_m.group(1) if reg_m else "o"

    protos_m = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;\s*local\s+" + re.escape(reg_var), vm_hdr)
    protos_var = protos_m.group(1) if protos_m else "p"

    top_m = re.search(r"\*=\s*-1\s+local\s+([A-Za-z_]\w*)\s*=", vm_hdr)
    top_var = top_m.group(1) if top_m else "P"

    vararg_m = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*\{\.\.\.\}", vm_hdr)
    vararg_var = vararg_m.group(1) if vararg_m else "A"

    vlen_m = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*\('#',\.\.\.\)", vm_hdr)
    vararg_len_var = vlen_m.group(1) if vlen_m else "y"

    unpack_var = "C"
    for um in re.finditer(r"\b([A-Za-z_]\w*)\(\s*" + re.escape(reg_var) + r"\s*,", loop_slice):
        cand = um.group(1)
        if cand not in LUA_KEYWORDS and cand != reg_var:
            unpack_var = cand
            break

    wrap_var = "j"
    for wm in re.finditer(r"=\s*([A-Za-z_]\w*)\(\s*" + re.escape(reg_var) + r"\s*\[", loop_slice):
        cand = wm.group(1)
        if cand not in LUA_KEYWORDS and cand != reg_var:
            wrap_var = cand
            break

    field_map: dict[str, str] = {}
    for k, v in nums.items():
        if v == 2:
            field_map[k] = "__A"
        elif v == 3:
            field_map[k] = "__B"
        elif v == 4:
            field_map[k] = "__C"

    return VMContext(
        inst_var=meta["inst_var"],
        insts_var=meta["insts_var"],
        pc_var=meta["pc_var"],
        op_var=meta["op_var"],
        reg_var=reg_var,
        upval_var=upval_var,
        env_var=env_var,
        protos_var=protos_var,
        top_var=top_var,
        vararg_var=vararg_var,
        vararg_len_var=vararg_len_var,
        unpack_var=unpack_var,
        wrap_var=wrap_var,
        nums=nums,
        field_map=field_map,
    )


def strip_leading_locals(tokens: list[Token]) -> tuple[list[Token], set[str]]:
    local_vars: set[str] = set()
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i].kind == "KW" and tokens[i].value == "local":
            j = i + 1
            names = []
            while j < n and tokens[j].kind == "ID":
                names.append(tokens[j].value)
                j += 1
                if j < n and tokens[j].value == ",":
                    j += 1
                else:
                    break
            if j < n and tokens[j].value == ";":
                local_vars.update(names)
                i = j + 1
                continue
            if j < n and tokens[j].value != "=":
                local_vars.update(names)
                i = j
                continue
        break
    return tokens[i:], local_vars


def split_superoperator(tokens: list[Token], ctx: VMContext) -> tuple[list[list[Token]], set[str]]:
    tokens, local_vars = strip_leading_locals(tokens)
    parts: list[list[Token]] = []
    cur: list[Token] = []
    i = 0
    n = len(tokens)
    depth = 0
    while i < n:
        t = tokens[i]
        if t.kind == "KW":
            if t.value in ("while", "for", "if", "function"):
                depth += 1
            elif t.value == "end":
                depth = max(0, depth - 1)
        if depth == 0 and i + 10 < n:
            t0, t1, t2, t3, t4 = tokens[i], tokens[i + 1], tokens[i + 2], tokens[i + 3], tokens[i + 4]
            if (
                t0.kind == "ID" and t0.value == ctx.pc_var
                and t1.value == "="
                and t2.kind == "ID" and t2.value == ctx.pc_var
                and t3.value == "+"
                and (t4.value == "1" or (t4.kind == "ID" and ctx.nums.get(t4.value) == 1))
            ):
                k = i + 5
                if k < n and tokens[k].value == ";":
                    k += 1
                if (
                    k + 5 < n
                    and tokens[k].kind == "ID" and tokens[k].value == ctx.inst_var
                    and tokens[k + 1].value == "="
                    and tokens[k + 2].kind == "ID" and tokens[k + 2].value == ctx.insts_var
                    and tokens[k + 3].value == "["
                    and tokens[k + 4].kind == "ID" and tokens[k + 4].value == ctx.pc_var
                    and tokens[k + 5].value == "]"
                ):
                    parts.append(cur)
                    cur = []
                    k += 6
                    if k < n and tokens[k].value == ";":
                        k += 1
                    i = k
                    continue
        cur.append(t)
        i += 1
    if cur:
        parts.append(cur)
    return parts, local_vars


def normalize_subhandler(tokens: list[Token], ctx: VMContext, handler_locals: set[str]) -> str:
    local_declared = set(handler_locals)
    for idx, t in enumerate(tokens):
        if t.kind == "KW" and t.value == "local" and idx + 1 < len(tokens) and tokens[idx + 1].kind == "ID":
            j = idx + 1
            while j < len(tokens) and tokens[j].kind == "ID":
                local_declared.add(tokens[j].value)
                j += 1
                if j < len(tokens) and tokens[j].value == ",":
                    j += 1
                else:
                    break
        elif t.kind == "KW" and t.value == "for" and idx + 1 < len(tokens) and tokens[idx + 1].kind == "ID":
            local_declared.add(tokens[idx + 1].value)

    pair_var = None
    pair_start = 0
    off = 1 if (len(tokens) >= 1 and tokens[0].kind == "KW" and tokens[0].value == "local") else 0
    if (
        len(tokens) >= off + 8
        and tokens[off].kind == "ID"
        and tokens[off + 1].value == "="
        and tokens[off + 2].value == "{"
        and tokens[off + 3].kind == "ID" and tokens[off + 3].value == ctx.reg_var
        and tokens[off + 4].value == ","
        and tokens[off + 5].kind == "ID" and tokens[off + 5].value == ctx.inst_var
        and tokens[off + 6].value == "}"
    ):
        pair_var = tokens[off].value
        pair_start = off + 7
        if pair_start < len(tokens) and tokens[pair_start].value == ";":
            pair_start += 1

    vm_map = {
        ctx.reg_var: "__R",
        ctx.env_var: "__G",
        ctx.upval_var: "__U",
        ctx.protos_var: "__P",
        ctx.pc_var: "__PC",
        ctx.top_var: "__TOP",
        ctx.vararg_var: "__VARARG",
        ctx.vararg_len_var: "__VARARG_LEN",
        ctx.unpack_var: "__UNPACK",
        ctx.wrap_var: "__WRAP",
    }

    out: list[Token] = []
    i = pair_start
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if (
            pair_var is not None
            and t.kind == "ID" and t.value == pair_var
            and i + 3 < n
            and tokens[i + 1].value == "["
            and tokens[i + 3].value == "]"
        ):
            idx_tok = tokens[i + 2]
            idx_val = ctx.nums.get(idx_tok.value) if idx_tok.kind == "ID" else (int(idx_tok.value) if idx_tok.kind == "NUM" and idx_tok.value.isdigit() else None)
            if idx_val == 1:
                out.append(Token("ID", "__R", t.pos))
                i += 4
                continue
            elif idx_val == 2 and i + 6 < n and tokens[i + 4].value == "[" and tokens[i + 6].value == "]":
                ftok = tokens[i + 5]
                fcanon = ctx.field_map.get(ftok.value, ftok.value)
                out.append(Token("ID", fcanon, t.pos))
                i += 7
                continue

        if (
            t.kind == "ID" and t.value == ctx.inst_var
            and i + 3 < n
            and tokens[i + 1].value == "["
            and tokens[i + 2].kind == "ID"
            and tokens[i + 3].value == "]"
            and tokens[i + 2].value in ctx.field_map
        ):
            out.append(Token("ID", ctx.field_map[tokens[i + 2].value], t.pos))
            i += 4
            continue

        if t.kind == "ID":
            if t.value in vm_map and t.value not in handler_locals:
                out.append(Token("ID", vm_map[t.value], t.pos))
                i += 1
                continue
            if t.value in ctx.nums and t.value not in local_declared:
                nv = ctx.nums[t.value]
                if isinstance(nv, (int, float)) and int(nv) == nv:
                    out.append(Token("NUM", str(int(nv)), t.pos))
                    i += 1
                    continue

        out.append(t)
        i += 1

    while out and out[-1].value == ";":
        out.pop()
    return tokens_to_str(out)


def classify_normalized(norm: str) -> tuple[str, dict[str, Any]]:
    s = norm.replace(" ", "")

    if s in ("doreturnend", "return", "doreturn;end"):
        return ("RETURN_NONE", {})

    m = re.match(r"^doreturn__R\[(__[ABC])\]end$", s)
    if m:
        return ("RETURN_ONE", {"a": m.group(1)[2:]})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])do?return__UNPACK\(__R,\1,__TOP\)end$", s)
    if m:
        return ("RETURN_TOP", {"a": m.group(2)[2:]})

    m = re.match(r"^do?return__UNPACK\(__R,(__[ABC]),(__[ABC])\)end$", s)
    if m:
        return ("RETURN_RANGE", {"a": m.group(1)[2:], "b": m.group(2)[2:]})

    m = re.match(r"^__PC=(__[ABC])$", s)
    if m:
        return ("JMP", {"b": m.group(1)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=(__[ABC])$", s)
    if m:
        return ("LOADK", {"a": m.group(1)[2:], "b": m.group(2)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=__R\[(__[ABC])\]$", s)
    if m:
        return ("MOVE", {"a": m.group(1)[2:], "b": m.group(2)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=\((__[ABC])~=0\)$", s)
    if m:
        return ("LOADBOOL", {"a": m.group(1)[2:], "b": m.group(2)[2:], "skip": False})

    m = re.match(r"^__R\[(__[ABC])\]=\((__[ABC])~=0\);__PC=__PC\+1$", s)
    if m:
        return ("LOADBOOL", {"a": m.group(1)[2:], "b": m.group(2)[2:], "skip": True})

    m = re.match(r"^for([A-Za-z_]\w*)=(__[ABC]),(__[ABC])do__R\[\1\]=nil;?end$", s)
    if m:
        return ("LOADNIL", {"a": m.group(2)[2:], "b": m.group(3)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=__G\[(__[ABC])\]$", s)
    if m:
        return ("GETGLOBAL", {"a": m.group(1)[2:], "b": m.group(2)[2:]})

    m = re.match(r"^__G\[(__[ABC])\]=__R\[(__[ABC])\]$", s)
    if m:
        return ("SETGLOBAL", {"b": m.group(1)[2:], "a": m.group(2)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=__U\[(__[ABC])\]$", s)
    if m:
        return ("GETUPVAL", {"a": m.group(1)[2:], "b": m.group(2)[2:]})

    m = re.match(r"^__U\[(__[ABC])\]=__R\[(__[ABC])\]$", s)
    if m:
        return ("SETUPVAL", {"b": m.group(1)[2:], "a": m.group(2)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=\{\}$", s)
    if m:
        return ("NEWTABLE", {"a": m.group(1)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]=__R\[(__[ABC])\]\[__R\[(__[ABC])\]\]$", s)
    if m:
        return ("GETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "c_is_k": False})

    m = re.match(r"^__R\[(__[ABC])\]=__R\[(__[ABC])\]\[(__[ABC])\]$", s)
    if m:
        return ("GETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "c_is_k": True})

    m = re.match(r"^__R\[(__[ABC])\]\[__R\[(__[ABC])\]\]=__R\[(__[ABC])\]$", s)
    if m:
        return ("SETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "b_is_k": False, "c_is_k": False})

    m = re.match(r"^__R\[(__[ABC])\]\[(__[ABC])\]=__R\[(__[ABC])\]$", s)
    if m:
        return ("SETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "b_is_k": True, "c_is_k": False})

    m = re.match(r"^__R\[(__[ABC])\]\[__R\[(__[ABC])\]\]=(__[ABC])$", s)
    if m:
        return ("SETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "b_is_k": False, "c_is_k": True})

    m = re.match(r"^__R\[(__[ABC])\]\[(__[ABC])\]=(__[ABC])$", s)
    if m:
        return ("SETTABLE", {"a": m.group(1)[2:], "b": m.group(2)[2:], "c": m.group(3)[2:], "b_is_k": True, "c_is_k": True})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?([A-Za-z_]\w*)=__R\[(__[ABC])\];__R\[\1\+1\]=\3;__R\[\1\]=\3\[(__[ABC])\]$",
        s,
    )
    if m:
        return ("SELF", {"a": m.group(2)[2:], "b": m.group(4)[2:], "c": m.group(5)[2:], "c_is_k": True})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?([A-Za-z_]\w*)=__R\[(__[ABC])\];__R\[\1\+1\]=\3;__R\[\1\]=\3\[__R\[(__[ABC])\]\]$",
        s,
    )
    if m:
        return ("SELF", {"a": m.group(2)[2:], "b": m.group(4)[2:], "c": m.group(5)[2:], "c_is_k": False})

    m = re.match(r"^__R\[(__[ABC])\]=(__R\[__[ABC]\]|__[ABC])([+\-*/%^])(__R\[__[ABC]\]|__[ABC])$", s)
    if m:
        return ("BINOP", {"a": m.group(1)[2:], "lhs": m.group(2), "op": m.group(3), "rhs": m.group(4)})

    m = re.match(r"^__R\[(__[ABC])\]=(-|\#|not)__R\[(__[ABC])\]$", s)
    if m:
        return ("UNOP", {"a": m.group(1)[2:], "op": m.group(2), "b": m.group(3)[2:]})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?([A-Za-z_]\w*)=__R\[\1\]for[A-Za-z_]\w*=\1\+1,(__[ABC])do\3=\3\.\.__R\[[A-Za-z_]\w*\];?end;__R\[(__[ABC])\]=\3$",
        s,
    )
    if m:
        return ("CONCAT", {"a": m.group(5)[2:], "b": m.group(2)[2:], "c": m.group(4)[2:]})

    m = re.match(
        r"^if\((__R\[__[ABC]\]|__[ABC])(==|~=|<=|<|>=|>)(__R\[__[ABC]\]|__[ABC])\)then__PC=__PC\+1;else__PC=(__[ABC]);end$",
        s,
    )
    if m:
        return ("CMP", {"lhs": m.group(1), "op": m.group(2), "rhs": m.group(3), "jmp": m.group(4)[2:]})

    m = re.match(r"^if(not)?__R\[(__[ABC])\]then__PC=__PC\+1;else__PC=(__[ABC]);end$", s)
    if m:
        return ("TEST", {"neg": bool(m.group(1)), "a": m.group(2)[2:], "jmp": m.group(3)[2:]})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=__R\[(__[ABC])\];if(not)?\1then__PC=__PC\+1;else__R\[(__[ABC])\]=\1;__PC=(__[ABC]);end$",
        s,
    )
    if m:
        return ("TESTSET", {"neg": bool(m.group(3)), "b": m.group(2)[2:], "a": m.group(4)[2:], "jmp": m.group(5)[2:]})

    m = re.match(r"^__R\[(__[ABC])\]\(\)$", s)
    if m:
        return ("CALL", {"a": m.group(1)[2:], "nargs": 0, "nrets": 0})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]\(__R\[\1\+1\]\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "nargs": 1, "nrets": 0})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]=__R\[\1\]\(__R\[\1\+1\]\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "nargs": 1, "nrets": 1})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]=__R\[\1\]\(\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "nargs": 0, "nrets": 1})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]\(__UNPACK\(__R,\1\+1,(__[ABC])\)\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "b": m.group(3)[2:], "nargs": "B", "nrets": 0})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]=__R\[\1\]\(__UNPACK\(__R,\1\+1,(__[ABC])\)\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "b": m.group(3)[2:], "nargs": "B", "nrets": 1})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]\(__UNPACK\(__R,\1\+1,__TOP\)\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "nargs": "TOP", "nrets": 0})

    m = re.match(r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])__R\[\1\]=__R\[\1\]\(__UNPACK\(__R,\1\+1,__TOP\)\)$", s)
    if m:
        return ("CALL", {"a": m.group(2)[2:], "nargs": "TOP", "nrets": 1})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])(?:local)?[A-Za-z_]\w*,[A-Za-z_]\w*=__WRAP\(__R\[\1\]\(__UNPACK\(__R,\1\+1,(__[ABC]|__TOP)\)\)\)",
        s,
    )
    if m:
        b = m.group(3)
        return ("CALL_TOP", {"a": m.group(2)[2:], "b": "TOP" if b == "__TOP" else b[2:]})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])(?:local)?[A-Za-z_]\w*,[A-Za-z_]\w*=__WRAP\(__R\[\1\]\((__R\[\1\+1\])?\)\)",
        s,
    )
    if m:
        return ("CALL_TOP", {"a": m.group(2)[2:], "b": "1" if m.group(3) else "0"})

    m = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC])(?:local)?[A-Za-z_]\w*,\.\.\.=__R\[\1\]\(__UNPACK\(__R,\1\+1,(__[ABC]|__TOP)\)\)",
        s,
    )
    if m:
        b = m.group(3)
        return ("CALL_MULTI", {"a": m.group(2)[2:], "b": "TOP" if b == "__TOP" else b[2:]})

    m2 = re.match(r"^__R\[(__[ABC])\]=[A-Za-z_0-9]+\([A-Za-z_0-9]+\[(__[ABC])\],nil,__G\)$", s)
    if m2:
        return ("CLOSURE_SIMPLE", {"a": m2.group(1)[2:], "b": m2.group(2)[2:]})

    if "__index=function" in s and "for" in s:
        m2 = re.search(r"[A-Za-z_0-9]+\[(__[ABC])\].*1,(__[ABC])do", s)
        m_a = re.search(r"__R\[(__[ABC])\]=", s)
        if m2 and m_a:
            return ("CLOSURE_UPVAL", {"a": m_a.group(1)[2:], "b": m2.group(1)[2:], "nups": m2.group(2)[2:]})

    if "for" not in s and "__PC=__PC+1" not in s:
        pass

    m_fp = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?[A-Za-z_]\w*=__R\[\1\](?:local)?[A-Za-z_]\w*=__R\[\1\+2\];if\([A-Za-z_]\w*>0\)thenif\([A-Za-z_]\w*>__R\[\1\+1\]\)then__PC=(__[ABC]);",
        s,
    )
    if m_fp:
        return ("FORPREP", {"a": m_fp.group(2)[2:], "b": m_fp.group(3)[2:]})

    m_fl = re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?[A-Za-z_]\w*=__R\[\1\+2\];(?:local)?[A-Za-z_]\w*=__R\[\1\]\+[A-Za-z_]\w*;__R\[\1\]=[A-Za-z_]\w*;if\([A-Za-z_]\w*>0\)thenif\([A-Za-z_]\w*<=__R\[\1\+1\]\)then__PC=(__[ABC]);",
        s,
    )
    if m_fl:
        return ("FORLOOP", {"a": m_fl.group(2)[2:], "b": m_fl.group(3)[2:]})

    if "__R[" in s and ("+2](" in s or "+1]," in s) and "__PC=" in s:
        m_tf = re.search(r"(?:local)?[A-Za-z_]\w*=(__[ABC]);.*__PC=(__[ABC])", s)
        if m_tf:
            return ("TFORLOOP", {"a": m_tf.group(1)[2:], "b": m_tf.group(2)[2:]})

    if ("__TOP" in s and "for" in s and "]=__R[" in s) or re.match(
        r"^(?:local)?([A-Za-z_]\w*)=(__[ABC]);(?:local)?([A-Za-z_]\w*)=__R\[\1\];for[A-Za-z_]\w*=\1\+1,(__[ABC])do[A-Za-z_]\w*\(\3,__R\[[A-Za-z_]\w*\]\)end$",
        s,
    ):
        m_sl = re.search(r"(?:local)?[A-Za-z_]\w*=(__[ABC]);", s)
        if m_sl:
            return ("SETLIST", {"a": m_sl.group(1)[2:]})

    if "__VARARG" in s and "__TOP=" in s:
        m_va = re.search(r"(?:local)?[A-Za-z_]\w*=(__[ABC])", s)
        if m_va:
            return ("VARARG", {"a": m_va.group(1)[2:]})

    if "do" in s and "return" in s and "__UNPACK" in s:
        m_tc = re.search(r"__R\[(__[ABC])\]\(", s)
        if m_tc:
            return ("TAILCALL", {"a": m_tc.group(1)[2:]})

    return ("UNKNOWN", {"raw": norm})


def inst_field(inst: Any, idx: int) -> Any:
    if isinstance(inst, list):
        return inst[idx - 1] if 0 <= idx - 1 < len(inst) else None
    if isinstance(inst, dict):
        return inst.get(str(idx))
    return None


def fmt_const(val: Any) -> str:
    if val is None:
        return "nil"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        if isinstance(val, float) and val.is_integer():
            return str(int(val))
        return str(val)
    if isinstance(val, str):
        out = []
        for ch in val:
            o = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif o < 32 or o > 126:
                out.append(f"\\{o:03d}")
            else:
                out.append(ch)
        return '"' + "".join(out) + '"'
    return str(val)


def fmt_global(val: Any) -> str:
    if isinstance(val, str) and LUA_IDENT_RE.match(val) and val not in LUA_KEYWORDS:
        return val
    return f"_G[{fmt_const(val)}]"


def fmt_index(base: str, key: Any) -> str:
    if isinstance(key, str) and LUA_IDENT_RE.match(key) and key not in LUA_KEYWORDS:
        return f"{base}.{key}"
    return f"{base}[{fmt_const(key)}]"


def resolve_rk(expr: str, fields: dict[str, Any]) -> str:
    if expr.startswith("__R[__"):
        f = expr[6:-1]
        return f"v{fields[f]}"
    if expr.startswith("__"):
        return fmt_const(fields[expr[2:]])
    return expr


def get_child_proto(child_protos: Any, p_idx: int) -> Any:
    if isinstance(child_protos, list):
        return child_protos[p_idx] if 0 <= p_idx < len(child_protos) else None
    if isinstance(child_protos, dict):
        if str(p_idx) in child_protos:
            return child_protos[str(p_idx)]
        return child_protos.get(p_idx)
    return None


def expand_proto(proto: Any, handlers: dict[int, list[Token]], ctx: VMContext) -> tuple[list[dict[str, Any]], dict[int, int]]:
    insts = proto[0] if isinstance(proto, list) else []
    ir: list[dict[str, Any]] = []
    pc_to_ir: dict[int, int] = {}
    pc = 0
    n = len(insts)
    while pc < n:
        pc_to_ir[pc + 1] = len(ir)
        inst = insts[pc]
        op_id = inst_field(inst, 1)
        toks = handlers.get(op_id)
        if toks is None:
            ir.append({"kind": "UNKNOWN", "info": {"raw": f"missing opcode {op_id}"}, "fields": {}, "orig_pc": pc + 1})
            pc += 1
            continue
        subs, h_locals = split_superoperator(toks, ctx)
        for sub_idx, sub in enumerate(subs):
            if pc >= n:
                break
            cur_inst = insts[pc]
            if sub_idx > 0:
                pc_to_ir[pc + 1] = len(ir)
            fields = {
                "A": inst_field(cur_inst, 2),
                "B": inst_field(cur_inst, 3),
                "C": inst_field(cur_inst, 4),
            }
            norm = normalize_subhandler(sub, ctx, h_locals)
            kind, info = classify_normalized(norm)
            ir.append({"kind": kind, "info": info, "fields": fields, "orig_pc": pc + 1})
            pc += 1
            if kind == "CLOSURE_UPVAL":
                nups_field = info.get("nups", "C")
                nups = fields.get(nups_field) or 0
                upvals = []
                for _ in range(int(nups)):
                    if pc < n:
                        uinst = insts[pc]
                        uop = inst_field(uinst, 1)
                        ub = inst_field(uinst, 3)
                        upvals.append((uop, ub))
                        pc += 1
                ir[-1]["info"]["upvals"] = upvals
    pc_to_ir[n + 1] = len(ir)
    return ir, pc_to_ir


def lift_proto(
    proto: Any,
    handlers: dict[int, list[Token]],
    ctx: VMContext,
    indent: int = 0,
    func_name: str | None = None,
) -> str:
    ir, pc_to_ir = expand_proto(proto, handlers, ctx)
    child_protos = proto[1] if isinstance(proto, list) and len(proto) > 1 else []
    numparams = int(proto[2]) if isinstance(proto, list) and len(proto) > 2 and proto[2] is not None else 0
    return decompile_ir_to_lua(
        ir,
        pc_to_ir,
        child_protos,
        numparams,
        lambda p: expand_proto(p, handlers, ctx),
        get_child_proto,
        indent=indent,
        func_name=func_name,
        is_root=True,
    )
    pad = "    " * indent

    if func_name is not None:
        params = ", ".join(f"v{i}" for i in range(numparams))
        lines.append(f"{pad}local function {func_name}({params})")
        body_pad = "    " * (indent + 1)
    else:
        body_pad = pad

    jump_targets: set[int] = set()
    for item in ir:
        k = item["kind"]
        inf = item["info"]
        f = item["fields"]
        if k == "JMP":
            jump_targets.add(pc_to_ir.get(f[inf["b"]], f[inf["b"]]))
        elif k in ("CMP", "TEST", "TESTSET"):
            jump_targets.add(pc_to_ir.get(f[inf["jmp"]], f[inf["jmp"]]))

    for idx, item in enumerate(ir):
        if idx in jump_targets:
            lines.append(f"{body_pad}::pc_{idx}::")
        kind = item["kind"]
        info = item["info"]
        f = item["fields"]

        def reg(name: str) -> str:
            return f"v{f[name]}"

        def target_label(field_name: str) -> str:
            tpc = f[field_name]
            nir = pc_to_ir.get(tpc, tpc)
            return f"pc_{nir}"

        if kind == "MOVE":
            lines.append(f"{body_pad}local {reg(info['a'])} = {reg(info['b'])}")
        elif kind == "LOADK":
            lines.append(f"{body_pad}local {reg(info['a'])} = {fmt_const(f[info['b']])}")
        elif kind == "LOADBOOL":
            val = "true" if f[info["b"]] != 0 else "false"
            lines.append(f"{body_pad}local {reg(info['a'])} = {val}")
        elif kind == "LOADNIL":
            av = f[info["a"]]
            bv = f[info["b"]]
            if isinstance(av, (int, float)) and isinstance(bv, (int, float)):
                a = int(av)
                b = int(bv)
                regs = ", ".join(f"v{r}" for r in range(a, b + 1))
                nils = ", ".join("nil" for _ in range(a, b + 1))
                lines.append(f"{body_pad}local {regs} = {nils}")
            else:
                lines.append(f"{body_pad}local {reg(info['a'])} = nil")
        elif kind == "GETGLOBAL":
            lines.append(f"{body_pad}local {reg(info['a'])} = {fmt_global(f[info['b']])}")
        elif kind == "SETGLOBAL":
            lines.append(f"{body_pad}{fmt_global(f[info['b']])} = {reg(info['a'])}")
        elif kind == "GETUPVAL":
            lines.append(f"{body_pad}local {reg(info['a'])} = upval_{f[info['b']]}")
        elif kind == "SETUPVAL":
            lines.append(f"{body_pad}upval_{f[info['b']]} = {reg(info['a'])}")
        elif kind == "NEWTABLE":
            lines.append(f"{body_pad}local {reg(info['a'])} = {{}}")
        elif kind == "GETTABLE":
            base = reg(info["b"])
            if info["c_is_k"]:
                expr = fmt_index(base, f[info["c"]])
            else:
                expr = f"{base}[{reg(info['c'])}]"
            lines.append(f"{body_pad}local {reg(info['a'])} = {expr}")
        elif kind == "SETTABLE":
            base = reg(info["a"])
            key_expr = fmt_const(f[info["b"]]) if info["b_is_k"] else reg(info["b"])
            val_expr = fmt_const(f[info["c"]]) if info["c_is_k"] else reg(info["c"])
            if info["b_is_k"] and isinstance(f[info["b"]], str) and LUA_IDENT_RE.match(f[info["b"]]) and f[info["b"]] not in LUA_KEYWORDS:
                lines.append(f"{body_pad}{base}.{f[info['b']]} = {val_expr}")
            else:
                lines.append(f"{body_pad}{base}[{key_expr}] = {val_expr}")
        elif kind == "SELF":
            a = int(f[info["a"]])
            base = reg(info["b"])
            method = fmt_const(f[info["c"]]) if info["c_is_k"] else reg(info["c"])
            lines.append(f"{body_pad}local v{a + 1} = {base}")
            if info["c_is_k"]:
                lines.append(f"{body_pad}local v{a} = {fmt_index(base, f[info['c']])}")
            else:
                lines.append(f"{body_pad}local v{a} = {base}[{method}]")
        elif kind == "BINOP":
            lhs = resolve_rk(info["lhs"], f)
            rhs = resolve_rk(info["rhs"], f)
            lines.append(f"{body_pad}local {reg(info['a'])} = {lhs} {info['op']} {rhs}")
        elif kind == "UNOP":
            op = "not " if info["op"] == "not" else info["op"]
            lines.append(f"{body_pad}local {reg(info['a'])} = {op}{reg(info['b'])}")
        elif kind == "CONCAT":
            b = f[info["b"]]
            c = f[info["c"]]
            if isinstance(b, (int, float)) and isinstance(c, (int, float)):
                joined = " .. ".join(f"v{r}" for r in range(int(b), int(c) + 1))
                lines.append(f"{body_pad}local {reg(info['a'])} = {joined}")
            else:
                lines.append(f"{body_pad}local {reg(info['a'])} = \"\"")
        elif kind in ("CALL", "CALL_TOP", "CALL_MULTI"):
            a = int(f[info["a"]]) if isinstance(f[info["a"]], (int, float)) else 0
            nargs = info.get("nargs")
            if nargs is None:
                b_field = info.get("b", "0")
                if b_field == "TOP":
                    args = f"v{a + 1}, ..."
                elif b_field in ("0", "1"):
                    args = f"v{a + 1}" if b_field == "1" else ""
                else:
                    bv = f[b_field]
                    b_val = int(bv) if isinstance(bv, (int, float)) else a
                    args = ", ".join(f"v{r}" for r in range(a + 1, b_val + 1))
            elif nargs == 0:
                args = ""
            elif nargs == 1:
                args = f"v{a + 1}"
            elif nargs == "TOP":
                args = f"v{a + 1}, ..."
            else:
                bv = f[info["b"]]
                b_val = int(bv) if isinstance(bv, (int, float)) else a
                args = ", ".join(f"v{r}" for r in range(a + 1, b_val + 1))
            nrets = info.get("nrets", 1)
            if nrets == 0:
                lines.append(f"{body_pad}v{a}({args})")
            else:
                lines.append(f"{body_pad}local v{a} = v{a}({args})")
        elif kind == "TAILCALL":
            a = int(f[info["a"]]) if isinstance(f[info["a"]], (int, float)) else 0
            lines.append(f"{body_pad}return v{a}(v{a + 1}, ...)")
        elif kind == "RETURN_NONE":
            lines.append(f"{body_pad}return")
        elif kind == "RETURN_ONE":
            lines.append(f"{body_pad}return {reg(info['a'])}")
        elif kind == "RETURN_TOP":
            lines.append(f"{body_pad}return {reg(info['a'])}, ...")
        elif kind == "RETURN_RANGE":
            a = int(f[info["a"]]) if isinstance(f[info["a"]], (int, float)) else 0
            b = int(f[info["b"]]) if isinstance(f[info["b"]], (int, float)) else a
            rets = ", ".join(f"v{r}" for r in range(a, b + 1))
            lines.append(f"{body_pad}return {rets}")
        elif kind == "JMP":
            lines.append(f"{body_pad}goto {target_label(info['b'])}")
        elif kind == "CMP":
            lhs = resolve_rk(info["lhs"], f)
            rhs = resolve_rk(info["rhs"], f)
            lines.append(f"{body_pad}if not ({lhs} {info['op']} {rhs}) then goto {target_label(info['jmp'])} end")
        elif kind == "TEST":
            cond = f"not {reg(info['a'])}" if info["neg"] else reg(info["a"])
            lines.append(f"{body_pad}if not ({cond}) then goto {target_label(info['jmp'])} end")
        elif kind == "TESTSET":
            cond = f"not {reg(info['b'])}" if info["neg"] else reg(info["b"])
            lines.append(f"{body_pad}if {cond} then {reg(info['a'])} = {reg(info['b'])} goto {target_label(info['jmp'])} end")
        elif kind == "FORPREP":
            a = int(f[info["a"]]) if isinstance(f[info["a"]], (int, float)) else 0
            lines.append(f"{body_pad}for v{a + 3} = v{a}, v{a + 1}, v{a + 2} do")
        elif kind == "FORLOOP":
            lines.append(f"{body_pad}end")
        elif kind == "TFORLOOP":
            a = int(f[info["a"]]) if isinstance(f[info["a"]], (int, float)) else 0
            lines.append(f"{body_pad}for v{a + 3}, v{a + 4} in v{a}(v{a + 1}, v{a + 2}) do")
        elif kind == "CLOSURE_SIMPLE":
            p_idx = f[info["b"]]
            if isinstance(p_idx, (int, float)):
                p_idx = int(p_idx)
                cname = f"fn_{p_idx}_{idx}"
                cp = get_child_proto(child_protos, p_idx)
                if cp is not None:
                    lines.append(lift_proto(cp, handlers, ctx, indent + (1 if func_name else 0), cname))
                    lines.append(f"{body_pad}local {reg(info['a'])} = {cname}")
                else:
                    lines.append(f"{body_pad}local {reg(info['a'])} = function() end")
            else:
                lines.append(f"{body_pad}local {reg(info['a'])} = function() end")
        elif kind == "CLOSURE_UPVAL":
            p_idx = f[info["b"]]
            if isinstance(p_idx, (int, float)):
                p_idx = int(p_idx)
                cname = f"fn_{p_idx}_{idx}"
                cp = get_child_proto(child_protos, p_idx)
                if cp is not None:
                    lines.append(lift_proto(cp, handlers, ctx, indent + (1 if func_name else 0), cname))
                    lines.append(f"{body_pad}local {reg(info['a'])} = {cname}")
                else:
                    lines.append(f"{body_pad}local {reg(info['a'])} = function() end")
            else:
                lines.append(f"{body_pad}local {reg(info['a'])} = function() end")
        elif kind == "VARARG":
            lines.append(f"{body_pad}local {reg(info['a'])} = ...")
        elif kind == "SETLIST":
            av = f[info["a"]]
            a = int(av) if isinstance(av, (int, float)) else 0
            lines.append(f"{body_pad}table.move({{...}}, 1, #{{...}}, 1, v{a})")
        else:
            lines.append(f"{body_pad}__unhandled({fmt_const(info.get('raw', kind))})")

    if len(ir) in jump_targets:
        lines.append(f"{body_pad}::pc_{len(ir)}::")

    if func_name is not None:
        lines.append(f"{pad}end")

    return "\n".join(lines)
