import re
from typing import Any
from .v3_extractor import V3BytecodeReader, extract_lua_string_literal
from .v3_lifter import V3VMContext, expand_v3_proto, get_child_proto
from .v3_vm_parser import Token, find_block_end, tokenize_lua, walk_bst
from ..lua_decompiler import decompile_ir_to_lua


def is_federal_v3(source: str) -> bool:
    return "fxss_" in source and "by Federal#9999" in source


def lzw_decompress(encoded: str) -> bytes:
    dictionary: dict[int, bytes] = {i: bytes([i]) for i in range(256)}
    next_code = 256
    pos = 0
    n = len(encoded)

    def read_code() -> int:
        nonlocal pos
        ln = int(encoded[pos], 36)
        pos += 1
        val = int(encoded[pos : pos + ln], 36)
        pos += ln
        return val

    w = bytes([read_code()])
    out = bytearray(w)
    while pos < n:
        k = read_code()
        if k in dictionary:
            entry = dictionary[k]
        else:
            entry = w + w[:1]
        out.extend(entry)
        dictionary[next_code] = w + entry[:1]
        next_code += 1
        w = entry
    return bytes(out)


def parse_federal_deser_order(sub: str, deser_name: str) -> list[str]:
    sections: list[tuple[int, str]] = []
    m_co = re.search(r"local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\)\s*local\s+[A-Za-z_]\w*\s*=\s*\{\}\s*for\s+", sub)
    if m_co:
        sections.append((m_co.start(), "consts"))
    m_pr = re.search(r"=\s*" + re.escape(deser_name) + r"\(\)", sub)
    if m_pr:
        sections.append((m_pr.start(), "protos"))
    m_in = re.search(r"for\s+[A-Za-z_]\w*\s*=\s*1\s*,\s*[A-Za-z_]\w*\(\)\s*do\s*local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\)\s*;\s*if\s+", sub)
    if m_in:
        sections.append((m_in.start(), "insts"))
    m_np = re.search(r"\[3\]\s*=\s*[A-Za-z_]\w*\(\)", sub)
    if m_np:
        sections.append((m_np.start(), "numparams"))
    sections.sort(key=lambda x: x[0])
    order = [name for _, name in sections]
    if len(order) != 4:
        return ["consts", "numparams", "protos", "insts"]
    return order


def parse_federal_const_tags(sub: str) -> dict[int, str]:
    tag_map: dict[int, str] = {}
    m_blk = re.search(r"if\s*\(?[A-Za-z_]\w*==(\d+)\)?\s*then(.+?)end;", sub, re.DOTALL)
    if m_blk:
        blk = f"if({sub[m_blk.start():m_blk.end()]}"
        for p in re.split(r"\b(?:if|elseif)\b", blk):
            mc = re.match(r"\s*\(?[A-Za-z_]\w*==(\d+)\)?\s*then\s*(.+)", p, re.DOTALL)
            if not mc:
                continue
            tv = int(mc.group(1))
            body = mc.group(2)
            if "~=" in body:
                tag_map[tv] = "bool"
            elif body.count("()") >= 1:
                pass
    m_all = re.findall(r"(?:if|elseif)\s*\(?[A-Za-z_]\w*==(\d+)\)?\s*then\s*(.+?)(?=elseif|end;)", sub, re.DOTALL)
    if len(m_all) == 3:
        fns: list[tuple[int, str]] = []
        for tv_s, body in m_all:
            tv = int(tv_s)
            if "~=" in body:
                tag_map[tv] = "bool"
            else:
                mf = re.search(r"=\s*([A-Za-z_]\w*)\(\)", body)
                if mf:
                    fns.append((tv, mf.group(1)))
        for tv, fn_name in fns:
            if re.search(r"local\s+function\s+" + re.escape(fn_name) + r"\(\)\s*local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\)\s*;\s*local\s+", sub[:1]):
                pass
    if len(tag_map) != 3:
        return {2: "bool", 1: "double", 3: "str"}
    return tag_map


def extract_federal_data(source: str) -> dict[str, Any]:
    m_lzw = re.search(r"local\s+[A-Za-z_]\w*\s*=\s*fxss_[A-Za-z_0-9]+\s*\(\s*(['\"\[])", source)
    if not m_lzw:
        raise ValueError("Could not find Federal V3 LZW payload")
    raw_bytes, after_pos = extract_lua_string_literal(source, m_lzw.start(1))
    lzw_str = raw_bytes.decode("latin1")
    decompressed = lzw_decompress(lzw_str)

    m_xor = re.search(r"fxss_[A-Za-z_0-9]+\([^,]+,\s*(\d+)\)", source[after_pos : after_pos + 3000])
    xor_key = int(m_xor.group(1)) if m_xor else 0
    dec_bytes = bytes((b ^ xor_key) for b in decompressed)

    m_deser = re.search(r"local\s+function\s+([A-Za-z_]\w*)\(\)\s*local\s+[A-Za-z_]\w*=\{\};local\s+[A-Za-z_]\w*=\{\};", source[after_pos:])
    if not m_deser:
        raise ValueError("Could not find Federal V3 deserializer")
    deser_name = m_deser.group(1)
    deser_start = after_pos + m_deser.start()
    sub = source[deser_start : deser_start + 3500]

    order = parse_federal_deser_order(sub, deser_name)

    tag_map: dict[int, str] = {}
    dbl_fn_m = re.search(r"local\s+function\s+([A-Za-z_]\w*)\(\)\s*local\s+[A-Za-z_]\w*=[A-Za-z_]\w*\(\);\s*local\s+[A-Za-z_]\w*=[A-Za-z_]\w*\(\);", source[after_pos:deser_start])
    dbl_fn = dbl_fn_m.group(1) if dbl_fn_m else ""
    str_fn_m = re.search(r"local\s+function\s+([A-Za-z_]\w*)\([^)]+\)\s*local\s+[A-Za-z_]\w*;\s*if\s*\(not\s+", source[after_pos:deser_start])
    str_fn = str_fn_m.group(1) if str_fn_m else ""

    for tv_s, body in re.findall(r"(?:if|elseif)\s*\(?[A-Za-z_]\w*==(\d+)\)?\s*then\s*(.+?)(?=elseif|end;)", sub[:1200], re.DOTALL):
        tv = int(tv_s)
        if "~=" in body:
            tag_map[tv] = "bool"
        elif dbl_fn and f"={dbl_fn}()" in body:
            tag_map[tv] = "double"
        elif str_fn and f"={str_fn}()" in body:
            tag_map[tv] = "str"
    if len(tag_map) != 3:
        tag_map = {2: "bool", 1: "double", 3: "str"}

    reader = V3BytecodeReader(dec_bytes, order, tag_map)
    proto = reader.read_proto()
    return {
        "proto": proto,
        "deser_start": deser_start,
    }


def flatten_elseifs(tokens: list[Token]) -> list[Token]:
    out: list[Token] = []
    extra_ends: list[int] = []
    stack: list[str] = []
    for i, t in enumerate(tokens):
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
            elif t.value == "elseif":
                out.append(Token("KW", "else", t.pos))
                out.append(Token("KW", "if", t.pos))
                extra_ends.append(len(stack))
                continue
            elif t.value == "end":
                while extra_ends and extra_ends[-1] == len(stack):
                    extra_ends.pop()
                    out.append(Token("KW", "end", t.pos))
                if stack:
                    stack.pop()
        out.append(t)
    return out


def deobfuscate_federal_v3(source: str) -> str:
    data = extract_federal_data(source)
    proto = data["proto"]
    deser_start = data["deser_start"]

    m_loop = re.search(
        r"while\s+true\s+do\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]\s*;\s*([A-Za-z_]\w*)\s*=\s*\1\[1\]\s*;",
        source[deser_start:],
    )
    if not m_loop:
        raise ValueError("Could not find Federal V3 VM dispatch loop")

    inst_var = m_loop.group(1)
    insts_var = m_loop.group(2)
    pc_var = m_loop.group(3)
    op_var = m_loop.group(4)
    vm_start = deser_start + m_loop.start()

    raw_tokens = tokenize_lua(source, vm_start)
    end_loop = find_block_end(raw_tokens, 0)
    loop_tokens = flatten_elseifs(raw_tokens[: end_loop + 1])

    first_if = -1
    for i, t in enumerate(loop_tokens):
        if t.kind == "KW" and t.value == "if":
            first_if = i
            break

    raw_handlers: dict[int, list[Token]] = {}
    walk_bst(loop_tokens, first_if, len(loop_tokens) - 1, 0, 80, op_var, {}, raw_handlers)
    handlers = {k: [v] for k, v in raw_handlers.items()}

    pre_vm = source[max(0, vm_start - 1500) : vm_start]
    m_fn = re.findall(
        r"local\s+function\s+([A-Za-z_]\w*)\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)",
        pre_vm,
    )
    wrap_var_fn = m_fn[-1][0] if m_fn else "wrap"
    upval_var = m_fn[-1][2] if m_fn else "S"
    env_var = m_fn[-1][3] if m_fn else "u"

    m_top = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*-1\s*;", pre_vm)
    top_var = m_top.group(1) if m_top else "P"

    loop_slice = source[vm_start : vm_start + 30000]
    from collections import Counter
    reg_counts = Counter(
        m.group(1)
        for m in re.finditer(
            r"\b([A-Za-z_]\w*)\[\s*" + re.escape(inst_var) + r"\s*\[",
            loop_slice,
        )
        if m.group(1) not in (inst_var, insts_var, env_var, upval_var)
    )
    if reg_counts:
        reg_var = reg_counts.most_common(1)[0][0]
    else:
        m_regs = re.findall(r"local\s+([A-Za-z_]\w*)\s*=\s*\{\}\s*;", pre_vm)
        reg_var = m_regs[-1] if m_regs else "o"

    m_protos = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*\[2\]", pre_vm)
    protos_var = m_protos.group(1) if m_protos else "p"

    unpack_var = "unpack"
    for um in re.finditer(r"\b([A-Za-z_]\w*)\(\s*" + re.escape(reg_var) + r"\s*,", loop_slice):
        if um.group(1) not in ("if", "while", "for", "function", reg_var):
            unpack_var = um.group(1)
            break

    wrap_var = wrap_var_fn
    for wm in re.finditer(r"=\s*([A-Za-z_]\w*)\(\s*" + re.escape(reg_var) + r"\s*\[", loop_slice):
        if wm.group(1) not in ("if", "while", "for", "function", reg_var):
            wrap_var = wm.group(1)
            break

    patched_handlers: dict[int, list[list[Token]]] = {}
    for op_id, subs in handlers.items():
        new_subs: list[list[Token]] = []
        for sub in subs:
            nt: list[Token] = []
            idx = 0
            while idx < len(sub):
                if (
                    sub[idx].kind == "ID" and sub[idx].value == inst_var
                    and idx + 3 < len(sub)
                    and sub[idx + 1].value == "["
                    and sub[idx + 2].kind == "NUM"
                    and sub[idx + 3].value == "]"
                ):
                    fnum = sub[idx + 2].value
                    if fnum == "2":
                        nt.append(Token("ID", "__A", sub[idx].pos))
                        idx += 4
                        continue
                    elif fnum == "3":
                        nt.append(Token("ID", "__B", sub[idx].pos))
                        idx += 4
                        continue
                    elif fnum == "4":
                        nt.append(Token("ID", "__C", sub[idx].pos))
                        idx += 4
                        continue
                nt.append(sub[idx])
                idx += 1
            new_subs.append(nt)
        patched_handlers[op_id] = new_subs

    ctx = V3VMContext(
        inst_var=inst_var,
        insts_var=insts_var,
        pc_var=pc_var,
        op_var=op_var,
        reg_var=reg_var,
        upval_var=upval_var,
        env_var=env_var,
        protos_var=protos_var,
        top_var=top_var,
        unpack_var=unpack_var,
        wrap_var=wrap_var,
        c_table={},
        field_map={},
    )

    ir, pc_to_ir = expand_v3_proto(proto, patched_handlers, ctx)
    child_protos = proto[1] if isinstance(proto, list) and len(proto) > 1 else []
    numparams = int(proto[2]) if isinstance(proto, list) and len(proto) > 2 and proto[2] is not None else 0
    return decompile_ir_to_lua(
        ir,
        pc_to_ir,
        child_protos,
        numparams,
        lambda p: expand_v3_proto(p, patched_handlers, ctx),
        get_child_proto,
        indent=0,
        func_name=None,
        is_root=True,
    )
