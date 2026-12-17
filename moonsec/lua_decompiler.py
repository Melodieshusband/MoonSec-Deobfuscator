import re
from typing import Any

LUA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while",
}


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


def is_valid_ident(name: Any) -> bool:
    return isinstance(name, str) and bool(LUA_IDENT_RE.match(name)) and name not in LUA_KEYWORDS


def fmt_global(val: Any) -> str:
    if is_valid_ident(val):
        return val
    return f"_G[{fmt_const(val)}]"


def fmt_index(base: str, key: Any, key_is_const: bool) -> str:
    if key_is_const:
        if is_valid_ident(key):
            return f"{base}.{key}"
        return f"{base}[{fmt_const(key)}]"
    return f"{base}[{key}]"


def safe_int(v: Any, default: int = 0) -> int:
    if isinstance(v, (int, float)):
        return int(v)
    return default


def is_moonsec_preamble_stmt(line: str) -> bool:
    s = line.strip()
    if s.startswith("MoonSec_StringsHiddenAttr ="):
        return True
    if s.startswith("__secureeq ="):
        return True
    if "This file was protected with MoonSec V3" in s:
        return True
    if "discord.gg/gQEH2uZxUk" in s:
        return True
    return False


def get_inst_reads_writes(item: dict[str, Any]) -> tuple[list[int], list[int]]:
    k = item["kind"]
    inf = item["info"]
    f = item["fields"]
    reads: list[int] = []
    writes: list[int] = []

    if k == "MOVE":
        reads.append(safe_int(f.get(inf["b"])))
        writes.append(safe_int(f.get(inf["a"])))
    elif k in ("LOADK", "LOADBOOL", "GETGLOBAL", "GETUPVAL", "NEWTABLE", "VARARG", "CLOSURE_SIMPLE", "CLOSURE_UPVAL"):
        writes.append(safe_int(f.get(inf["a"])))
    elif k == "LOADNIL":
        a = safe_int(f.get(inf["a"]))
        b = safe_int(f.get(inf["b"]))
        if 0 <= b - a <= 250:
            writes.extend(range(a, b + 1))
        else:
            writes.append(a)
    elif k in ("SETGLOBAL", "SETUPVAL", "RETURN_ONE", "RETURN_TOP"):
        reads.append(safe_int(f.get(inf["a"])))
    elif k == "RETURN_RANGE":
        a = safe_int(f.get(inf["a"]))
        b = safe_int(f.get(inf["b"]))
        if 0 <= b - a <= 250:
            reads.extend(range(a, b + 1))
    elif k == "GETTABLE":
        reads.append(safe_int(f.get(inf["b"])))
        if not inf["c_is_k"]:
            reads.append(safe_int(f.get(inf["c"])))
        writes.append(safe_int(f.get(inf["a"])))
    elif k == "SETTABLE":
        reads.append(safe_int(f.get(inf["a"])))
        if not inf["b_is_k"]:
            reads.append(safe_int(f.get(inf["b"])))
        if not inf["c_is_k"]:
            reads.append(safe_int(f.get(inf["c"])))
    elif k == "SELF":
        a = safe_int(f.get(inf["a"]))
        reads.append(safe_int(f.get(inf["b"])))
        if not inf["c_is_k"]:
            reads.append(safe_int(f.get(inf["c"])))
        writes.extend([a, a + 1])
    elif k == "BINOP":
        if inf["lhs"].startswith("__R[__"):
            reads.append(safe_int(f.get(inf["lhs"][6:-1])))
        if inf["rhs"].startswith("__R[__"):
            reads.append(safe_int(f.get(inf["rhs"][6:-1])))
        writes.append(safe_int(f.get(inf["a"])))
    elif k == "UNOP":
        reads.append(safe_int(f.get(inf["b"])))
        writes.append(safe_int(f.get(inf["a"])))
    elif k == "CONCAT":
        b = safe_int(f.get(inf["b"]))
        c = safe_int(f.get(inf["c"]))
        if 0 <= c - b <= 250:
            reads.extend(range(b, c + 1))
        writes.append(safe_int(f.get(inf["a"])))
    elif k in ("CALL", "CALL_TOP", "CALL_MULTI", "TAILCALL"):
        a = safe_int(f.get(inf["a"]))
        reads.append(a)
        nargs = inf.get("nargs")
        if nargs == 1:
            reads.append(a + 1)
        elif nargs == "TOP":
            reads.append(a + 1)
        elif nargs is None or nargs == "B":
            bf = inf.get("b", "0")
            if bf in ("1", "TOP"):
                reads.append(a + 1)
            elif bf != "0":
                bv = safe_int(f.get(bf), a)
                if 0 <= bv - a <= 250:
                    reads.extend(range(a + 1, bv + 1))
        if inf.get("nrets", 1) != 0 and k != "TAILCALL":
            writes.append(a)
    elif k == "TEST":
        reads.append(safe_int(f.get(inf["a"])))
    elif k == "TESTSET":
        reads.append(safe_int(f.get(inf["b"])))
        writes.append(safe_int(f.get(inf["a"])))
    elif k == "CMP":
        if inf["lhs"].startswith("__R[__"):
            reads.append(safe_int(f.get(inf["lhs"][6:-1])))
        if inf["rhs"].startswith("__R[__"):
            reads.append(safe_int(f.get(inf["rhs"][6:-1])))
    elif k == "FORPREP":
        a = safe_int(f.get(inf["a"]))
        reads.extend([a, a + 1, a + 2])
    return reads, writes


def compute_def_use_counts(ir: list[dict[str, Any]]) -> dict[tuple[int, int], int]:
    counts: dict[tuple[int, int], int] = {}
    n = len(ir)
    all_rw = [get_inst_reads_writes(item) for item in ir]
    for i in range(n):
        _, writes = all_rw[i]
        for w in writes:
            uses = 0
            for j in range(i + 1, n):
                jk = ir[j]["kind"]
                r_j, w_j = all_rw[j]
                uses += r_j.count(w)
                if w in w_j:
                    break
                if jk in ("FORPREP", "FORLOOP", "TFORLOOP"):
                    uses += 2
                    break
                if jk in ("RETURN_NONE", "RETURN_ONE", "RETURN_TOP", "RETURN_RANGE"):
                    break
            counts[(i, w)] = uses
    return counts


def unescape_deobf_lua_str(s: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                out.append(10)
                i += 2
            elif nxt == "r":
                out.append(13)
                i += 2
            elif nxt == "t":
                out.append(9)
                i += 2
            elif nxt in ("\\", "'", '"'):
                out.append(ord(nxt))
                i += 2
            elif nxt.isdigit():
                j = i + 1
                while j < n and j < i + 4 and s[j].isdigit():
                    j += 1
                out.append(int(s[i + 1 : j]) % 256)
                i = j
            else:
                out.append(ord(nxt))
                i += 2
        else:
            out.append(ord(s[i]) & 0xFF)
            i += 1
    return bytes(out)


def decrypt_moonsec_hidestr(enc_bytes: bytes, step: int) -> str:
    state = 1
    out = bytearray()
    for b in enc_bytes:
        out.append((state + b) % 256)
        state = (state + step) % 256
    return out.decode("latin1")


def strip_v2_preamble_and_decrypt_strings(code: str) -> str:
    m_dec = re.search(
        r"local function (fn_\d+_\d+)\([^)]*\).*?string\.char.*?\nend\n([A-Za-z_]\w*)\s*=\s*\1\n",
        code,
        re.DOTALL,
    )
    if m_dec:
        dec_alias = m_dec.group(2)

        def repl_call(cm: re.Match) -> str:
            raw_s = unescape_deobf_lua_str(cm.group(1))
            step = int(cm.group(3))
            return fmt_const(decrypt_moonsec_hidestr(raw_s, step))

        code = re.sub(
            re.escape(dec_alias) + r'\("((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,\s*(-?\d+)\)',
            repl_call,
            code,
        )

        lines = code.splitlines()
        out_lines: list[str] = []
        skip_depth = 0
        in_preamble_fn = False
        for line in lines:
            st = line.strip()
            if not in_preamble_fn:
                if (
                    st.startswith("local function fn_")
                    and (
                        "__secureeq" in code
                        or "getconstants" in code
                        or f"= {m_dec.group(1)}" in code
                    )
                ):
                    idx_line = lines.index(line)
                    block_preview = "\n".join(lines[idx_line : idx_line + 30])
                    if (
                        "pcall(fn_0_3)" in block_preview
                        or "getconstants" in block_preview
                        or f"{dec_alias} = {m_dec.group(1)}" in block_preview
                    ):
                        in_preamble_fn = True
                        skip_depth = 1
                        continue
                if re.match(r"^local\s+v\d+\s*=\s*fn_\d+_\d+$", st):
                    continue
                if re.match(r"^(?:local\s+)?v\d+\s*=\s*(?:true|false)$", st) and not out_lines:
                    continue
                if re.match(r"^[A-Za-z_]\w*\s*=\s*(\{\}|fn_\d+_\d+)$", st):
                    continue
                if re.match(r"^if\s+fn_\d+_\d+\([^)]+\)\s+then$", st):
                    in_preamble_fn = True
                    skip_depth = 1
                    continue
                out_lines.append(line)
            else:
                if st.startswith("local function ") or st.startswith("function ") or st.startswith("if ") or st.startswith("for "):
                    if not st.endswith(" end"):
                        skip_depth += 1
                if st == "end":
                    skip_depth -= 1
                    if skip_depth <= 0:
                        in_preamble_fn = False
        return "\n".join(out_lines)
    return code


def decompile_ir_to_lua(
    ir: list[dict[str, Any]],
    pc_to_ir: dict[int, int],
    child_protos: Any,
    numparams: int,
    expand_fn: Any,
    get_child_fn: Any,
    indent: int = 0,
    func_name: str | None = None,
    upval_names: list[str] | None = None,
    is_root: bool = True,
) -> str:
    pad = "    " * indent
    body_indent = indent + 1 if func_name is not None else indent
    n = len(ir)
    def_uses = compute_def_use_counts(ir)

    def build_block_stmts(start_idx: int, end_idx: int, cur_indent: int) -> list[str]:
        bpad = "    " * cur_indent
        stmts: list[str] = []
        reg_expr: dict[int, tuple[str, int]] = {}
        declared_locals: set[int] = set(range(numparams))
        self_objs: dict[int, tuple[str, str]] = {}

        def get_reg_expr(r: int) -> str:
            if r in reg_expr:
                expr, _ = reg_expr.pop(r)
                return expr
            return f"v{r}"

        def set_reg(inst_idx: int, r: int, expr: str, force_emit: bool = False) -> None:
            if r in reg_expr:
                old_expr, _ = reg_expr.pop(r)
                if r not in declared_locals:
                    declared_locals.add(r)
                    stmts.append(f"{bpad}local v{r} = {old_expr}")
                else:
                    stmts.append(f"{bpad}v{r} = {old_expr}")
            uses = def_uses.get((inst_idx, r), 2)
            if not force_emit and uses <= 1:
                reg_expr[r] = (expr, inst_idx)
            else:
                if r not in declared_locals:
                    declared_locals.add(r)
                    stmts.append(f"{bpad}local v{r} = {expr}")
                else:
                    stmts.append(f"{bpad}v{r} = {expr}")

        def resolve_rk_expr(rk: str, f: dict[str, Any]) -> str:
            if rk.startswith("__R[__"):
                return get_reg_expr(safe_int(f.get(rk[6:-1])))
            if rk.startswith("__"):
                return fmt_const(f.get(rk[2:]))
            return rk

        i = start_idx
        while i < end_idx:
            item = ir[i]
            k = item["kind"]
            inf = item["info"]
            f = item["fields"]

            if k == "MOVE":
                a = safe_int(f.get(inf["a"]))
                b = safe_int(f.get(inf["b"]))
                set_reg(i, a, get_reg_expr(b))
                i += 1
            elif k == "LOADK":
                a = safe_int(f.get(inf["a"]))
                set_reg(i, a, fmt_const(f.get(inf["b"])))
                i += 1
            elif k == "LOADBOOL":
                a = safe_int(f.get(inf["a"]))
                val = "true" if f.get(inf["b"]) != 0 else "false"
                set_reg(i, a, val)
                i += 1
            elif k == "LOADNIL":
                a = safe_int(f.get(inf["a"]))
                b = safe_int(f.get(inf["b"]))
                if 0 <= b - a <= 250:
                    for r in range(a, b + 1):
                        set_reg(i, r, "nil")
                else:
                    set_reg(i, a, "nil")
                i += 1
            elif k == "GETGLOBAL":
                a = safe_int(f.get(inf["a"]))
                set_reg(i, a, fmt_global(f.get(inf["b"])))
                i += 1
            elif k == "SETGLOBAL":
                a = safe_int(f.get(inf["a"]))
                gname = fmt_global(f.get(inf["b"]))
                val_e = get_reg_expr(a)
                if gname != "__secureeq":
                    stmts.append(f"{bpad}{gname} = {val_e}")
                i += 1
            elif k == "GETUPVAL":
                a = safe_int(f.get(inf["a"]))
                uidx = safe_int(f.get(inf["b"]))
                uname = upval_names[uidx] if upval_names and 0 <= uidx < len(upval_names) else f"upval_{uidx}"
                set_reg(i, a, uname)
                i += 1
            elif k == "SETUPVAL":
                a = safe_int(f.get(inf["a"]))
                uidx = safe_int(f.get(inf["b"]))
                uname = upval_names[uidx] if upval_names and 0 <= uidx < len(upval_names) else f"upval_{uidx}"
                stmts.append(f"{bpad}{uname} = {get_reg_expr(a)}")
                i += 1
            elif k == "NEWTABLE":
                a = safe_int(f.get(inf["a"]))
                tbl_items: list[str] = []
                j = i + 1
                while j < end_idx:
                    nxt = ir[j]
                    if nxt["kind"] == "SETTABLE" and safe_int(nxt["fields"].get(nxt["info"]["a"])) == a:
                        nf = nxt["fields"]
                        ninf = nxt["info"]
                        bkey = nf.get(ninf["b"]) if ninf["b_is_k"] else get_reg_expr(safe_int(nf.get(ninf["b"])))
                        cval = fmt_const(nf.get(ninf["c"])) if ninf["c_is_k"] else get_reg_expr(safe_int(nf.get(ninf["c"])))
                        if ninf["b_is_k"] and is_valid_ident(bkey):
                            tbl_items.append(f"{bkey} = {cval}")
                        elif ninf["b_is_k"]:
                            tbl_items.append(f"[{fmt_const(bkey)}] = {cval}")
                        else:
                            tbl_items.append(f"[{bkey}] = {cval}")
                        j += 1
                    else:
                        break
                tbl_expr = "{ " + ", ".join(tbl_items) + " }" if tbl_items else "{}"
                set_reg(i, a, tbl_expr)
                i = j
            elif k == "GETTABLE":
                a = safe_int(f.get(inf["a"]))
                base = get_reg_expr(safe_int(f.get(inf["b"])))
                if inf["c_is_k"]:
                    expr = fmt_index(base, f.get(inf["c"]), True)
                else:
                    expr = fmt_index(base, get_reg_expr(safe_int(f.get(inf["c"]))), False)
                set_reg(i, a, expr)
                i += 1
            elif k == "SETTABLE":
                a = safe_int(f.get(inf["a"]))
                base = get_reg_expr(a)
                bkey = f.get(inf["b"]) if inf["b_is_k"] else get_reg_expr(safe_int(f.get(inf["b"])))
                cval = fmt_const(f.get(inf["c"])) if inf["c_is_k"] else get_reg_expr(safe_int(f.get(inf["c"])))
                lhs = fmt_index(base, bkey, inf["b_is_k"])
                stmts.append(f"{bpad}{lhs} = {cval}")
                i += 1
            elif k == "SELF":
                a = safe_int(f.get(inf["a"]))
                base = get_reg_expr(safe_int(f.get(inf["b"])))
                if inf["c_is_k"] and is_valid_ident(f.get(inf["c"])):
                    self_objs[a] = (base, str(f.get(inf["c"])))
                else:
                    mkey = fmt_const(f.get(inf["c"])) if inf["c_is_k"] else get_reg_expr(safe_int(f.get(inf["c"])))
                    set_reg(i, a + 1, base)
                    set_reg(i, a, fmt_index(base, mkey, False))
                i += 1
            elif k == "BINOP":
                a = safe_int(f.get(inf["a"]))
                lhs = resolve_rk_expr(inf["lhs"], f)
                rhs = resolve_rk_expr(inf["rhs"], f)
                set_reg(i, a, f"({lhs} {inf['op']} {rhs})")
                i += 1
            elif k == "UNOP":
                a = safe_int(f.get(inf["a"]))
                op = "not " if inf["op"] == "not" else inf["op"]
                set_reg(i, a, f"{op}{get_reg_expr(safe_int(f.get(inf['b'])))}")
                i += 1
            elif k == "CONCAT":
                a = safe_int(f.get(inf["a"]))
                b = safe_int(f.get(inf["b"]))
                c = safe_int(f.get(inf["c"]))
                if 0 <= c - b <= 250:
                    expr = " .. ".join(get_reg_expr(r) for r in range(b, c + 1))
                else:
                    expr = '""'
                set_reg(i, a, expr)
                i += 1
            elif k in ("CALL", "CALL_TOP", "CALL_MULTI"):
                a = safe_int(f.get(inf["a"]))
                nargs = inf.get("nargs")
                is_self = a in self_objs
                arg_start = a + 2 if is_self else a + 1
                arg_list: list[str] = []
                if nargs == 1:
                    if not is_self:
                        arg_list.append(get_reg_expr(a + 1))
                elif nargs == "TOP":
                    if a + 1 in reg_expr:
                        arg_list.append(get_reg_expr(a + 1))
                    else:
                        arg_list.append("...")
                elif nargs == 0:
                    pass
                else:
                    bf = inf.get("b", "0")
                    if bf == "TOP":
                        if a + 1 in reg_expr:
                            arg_list.append(get_reg_expr(a + 1))
                        else:
                            arg_list.append("...")
                    elif bf == "1":
                        if not is_self:
                            arg_list.append(get_reg_expr(a + 1))
                    elif bf != "0":
                        b_val = safe_int(f.get(bf), a)
                        if 0 <= b_val - arg_start <= 250:
                            for r in range(arg_start, b_val + 1):
                                arg_list.append(get_reg_expr(r))

                if is_self:
                    obj_expr, m_name = self_objs.pop(a)
                    call_expr = f"{obj_expr}:{m_name}({', '.join(arg_list)})"
                else:
                    fn_expr = get_reg_expr(a)
                    call_expr = f"{fn_expr}({', '.join(arg_list)})"

                nrets = inf.get("nrets", 1)
                if nrets == 0:
                    stmts.append(f"{bpad}{call_expr}")
                else:
                    set_reg(i, a, call_expr)
                i += 1
            elif k == "TAILCALL":
                a = safe_int(f.get(inf["a"]))
                if a in self_objs:
                    obj_expr, m_name = self_objs.pop(a)
                    stmts.append(f"{bpad}return {obj_expr}:{m_name}()")
                else:
                    stmts.append(f"{bpad}return {get_reg_expr(a)}()")
                i += 1
            elif k == "RETURN_NONE":
                i += 1
            elif k == "RETURN_ONE":
                a = safe_int(f.get(inf["a"]))
                stmts.append(f"{bpad}return {get_reg_expr(a)}")
                i += 1
            elif k == "RETURN_TOP":
                a = safe_int(f.get(inf["a"]))
                stmts.append(f"{bpad}return {get_reg_expr(a)}, ...")
                i += 1
            elif k == "RETURN_RANGE":
                a = safe_int(f.get(inf["a"]))
                b = safe_int(f.get(inf["b"]))
                if 0 <= b - a <= 250:
                    rets = ", ".join(get_reg_expr(r) for r in range(a, b + 1))
                else:
                    rets = get_reg_expr(a)
                stmts.append(f"{bpad}return {rets}")
                i += 1
            elif k in ("CLOSURE_SIMPLE", "CLOSURE_UPVAL"):
                a = safe_int(f.get(inf["a"]))
                p_idx = f.get(inf["b"])
                if isinstance(p_idx, (int, float)):
                    p_idx = int(p_idx)
                    cp = get_child_fn(child_protos, p_idx)
                    if cp is not None:
                        c_ir, c_pc2ir = expand_fn(cp)
                        c_children = cp[1] if isinstance(cp, list) and len(cp) > 1 else []
                        c_np = int(cp[2]) if isinstance(cp, list) and len(cp) > 2 and cp[2] is not None else 0
                        c_upvals: list[str] = []
                        for _, ureg in inf.get("upvals", []):
                            if isinstance(ureg, (int, float)):
                                c_upvals.append(f"v{int(ureg)}")
                            else:
                                c_upvals.append("upval")
                        cname = f"fn_{p_idx}_{i}"
                        c_code = decompile_ir_to_lua(
                            c_ir, c_pc2ir, c_children, c_np, expand_fn, get_child_fn,
                            indent=cur_indent, func_name=cname, upval_names=c_upvals, is_root=False,
                        )
                        stmts.append(c_code)
                        set_reg(i, a, cname)
                    else:
                        set_reg(i, a, "function() end")
                else:
                    set_reg(i, a, "function() end")
                i += 1
            elif k == "FORPREP":
                a = safe_int(f.get(inf["a"]))
                t_pc = pc_to_ir.get(safe_int(f.get(inf["b"])), end_idx)
                loop_end = t_pc
                if loop_end <= i or loop_end > end_idx:
                    loop_end = end_idx
                init_e = get_reg_expr(a)
                lim_e = get_reg_expr(a + 1)
                step_e = get_reg_expr(a + 2)
                step_str = "" if step_e == "1" else f", {step_e}"
                stmts.append(f"{bpad}for v{a + 3} = {init_e}, {lim_e}{step_str} do")
                body_stmts = build_block_stmts(
                    i + 1,
                    loop_end - 1 if loop_end > i + 1 and ir[loop_end - 1]["kind"] == "FORLOOP" else loop_end,
                    cur_indent + 1,
                )
                stmts.extend(body_stmts)
                stmts.append(f"{bpad}end")
                i = loop_end
            elif k == "FORLOOP":
                i += 1
            elif k == "TFORLOOP":
                a = safe_int(f.get(inf["a"]))
                stmts.append(f"{bpad}for v{a + 3}, v{a + 4} in {get_reg_expr(a)}({get_reg_expr(a + 1)}, {get_reg_expr(a + 2)}) do")
                i += 1
            elif k in ("CMP", "TEST", "TESTSET"):
                if k == "CMP":
                    lhs = resolve_rk_expr(inf["lhs"], f)
                    rhs = resolve_rk_expr(inf["rhs"], f)
                    cond_str = f"{lhs} {inf['op']} {rhs}"
                    false_pc = pc_to_ir.get(safe_int(f.get(inf["jmp"])), i + 1)
                elif k == "TEST":
                    r_e = get_reg_expr(safe_int(f.get(inf["a"])))
                    cond_str = f"not {r_e}" if inf["neg"] else r_e
                    false_pc = pc_to_ir.get(safe_int(f.get(inf["jmp"])), i + 1)
                else:
                    r_e = get_reg_expr(safe_int(f.get(inf["b"])))
                    cond_str = f"not {r_e}" if inf["neg"] else r_e
                    false_pc = pc_to_ir.get(safe_int(f.get(inf["jmp"])), i + 1)

                if "This file was protected with MoonSec V3" in cond_str or "discord.gg/gQEH2uZxUk" in cond_str:
                    skip_to = false_pc
                    if i + 1 < end_idx and ir[i + 1]["kind"] == "JMP":
                        j_pc = pc_to_ir.get(safe_int(ir[i + 1]["fields"].get(ir[i + 1]["info"]["b"])), skip_to)
                        skip_to = max(skip_to, j_pc)
                    if skip_to > i and skip_to <= end_idx:
                        i = skip_to
                        continue

                if i + 1 < end_idx and ir[i + 1]["kind"] == "JMP":
                    then_pc = pc_to_ir.get(safe_int(ir[i + 1]["fields"].get(ir[i + 1]["info"]["b"])), i + 2)
                    if then_pc == false_pc and then_pc > i + 1 and then_pc <= end_idx:
                        i = then_pc
                        continue
                    if false_pc == i + 2 and then_pc > false_pc and then_pc <= end_idx:
                        inv_cond = f"not ({cond_str})" if not cond_str.startswith("not ") else cond_str[4:]
                        stmts.append(f"{bpad}if {inv_cond} then")
                        stmts.extend(build_block_stmts(i + 2, then_pc, cur_indent + 1))
                        stmts.append(f"{bpad}end")
                        i = then_pc
                        continue
                    if then_pc > i + 1 and false_pc > then_pc and false_pc <= end_idx:
                        stmts.append(f"{bpad}if {cond_str} then")
                        stmts.extend(build_block_stmts(i + 2, false_pc, cur_indent + 1))
                        stmts.append(f"{bpad}end")
                        i = false_pc
                        continue
                if false_pc > i + 1 and false_pc <= end_idx:
                    stmts.append(f"{bpad}if {cond_str} then")
                    stmts.extend(build_block_stmts(i + 1, false_pc, cur_indent + 1))
                    stmts.append(f"{bpad}end")
                    i = false_pc
                    continue
                i += 1
            elif k == "JMP":
                t_pc = pc_to_ir.get(safe_int(f.get(inf["b"])), i + 1)
                if t_pc > i and t_pc <= end_idx:
                    i = t_pc
                else:
                    i += 1
            elif k == "VARARG":
                a = safe_int(f.get(inf["a"]))
                set_reg(i, a, "...")
                i += 1
            else:
                i += 1

        return stmts

    body_stmts = build_block_stmts(0, n, body_indent)

    cleaned: list[str] = []
    for st in body_stmts:
        if is_root and is_moonsec_preamble_stmt(st):
            continue
        cleaned.append(st)

    if func_name is not None:
        params = ", ".join(f"v{p}" for p in range(numparams))
        header = f"{pad}local function {func_name}({params})"
        footer = f"{pad}end"
        return "\n".join([header] + cleaned + [footer])
    res = "\n".join(cleaned)
    if is_root:
        res = strip_v2_preamble_and_decrypt_strings(res)
    return res
