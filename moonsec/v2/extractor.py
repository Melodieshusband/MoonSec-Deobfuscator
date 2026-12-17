import re
import struct
from typing import Any
from .vm_parser import Token, eval_const_expr, tokenize_lua

END_PATTERN = re.compile(
    r"return\s+([A-Za-z_]\w*)\(([A-Za-z_]\w*)\(\),\{\},([A-Za-z_]\w*)\(\)\)\(\)\s*end\)"
)
MSEC_START_PATTERN = re.compile(r"_msec\s*=\s*\(function\s*\([^)]*\)")


def split_top_level_expr(tokens: list[Token], start: int) -> tuple[list[Token], int]:
    n = len(tokens)
    depth = 0
    i = start
    while i < n:
        t = tokens[i]
        if t.kind == "KW":
            if t.value in ("function", "if", "while", "for"):
                depth += 1
            elif t.value == "do":
                if not (i > 0 and tokens[i - 1].kind == "KW" and tokens[i - 1].value in ("while", "for")):
                    depth += 1
            elif t.value == "end":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and t.value in ("local", "return"):
                break
        elif t.value in ("(", "{", "["):
            depth += 1
        elif t.value in (")", "}", "]"):
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and t.value == ";":
            break
        elif depth == 0 and t.kind == "ID" and i + 1 < n and tokens[i + 1].value in ("=", "+=", "-="):
            break
        i += 1
    return tokens[start:i], i


def extract_header_nums(source: str) -> dict[str, int | float]:
    m = MSEC_START_PATTERN.search(source)
    if not m:
        return {}
    start = m.end()
    ms_idx = source.find("..:::MoonSec::..", start)
    if ms_idx == -1:
        ms_idx = source.find("local function", start)
    if ms_idx == -1:
        ms_idx = min(len(source), start + 20000)

    tokens = tokenize_lua(source[start:ms_idx])
    nums: dict[str, int | float] = {}
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i].kind == "KW" and tokens[i].value == "local":
            if i + 2 < n and tokens[i + 1].kind == "ID" and tokens[i + 2].value == "=":
                name = tokens[i + 1].value
                expr_toks, next_i = split_top_level_expr(tokens, i + 3)
                val = eval_const_expr(expr_toks, nums)
                if val is not None:
                    nums[name] = val
                i = next_i
                continue
        i += 1
    return nums


def decode_moonsec_payload(source: str) -> tuple[bytes, int]:
    idx = source.find("..:::MoonSec::..")
    if idx == -1:
        raise ValueError("Could not find MoonSec V2 bytecode payload")
    step = 1
    pre = source[max(0, idx - 800) : idx]
    sm = re.search(r"local\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*=\s*(\d+)\s*,\s*(?:0x10|16)\b", pre)
    if sm:
        step = int(sm.group(1))
    q_idx = idx - 1
    while q_idx >= 0 and source[q_idx] not in ("'", '"', "["):
        q_idx -= 1
    if q_idx < 0:
        raise ValueError("Malformed MoonSec V2 payload string")
    quote = source[q_idx]
    if quote in ("'", '"'):
        end_idx = source.find(quote, idx)
        if end_idx == -1:
            raise ValueError("Unterminated MoonSec V2 payload string")
        raw = source[idx:end_idx]
        after_pos = end_idx + 1
    else:
        end_idx = source.find("]]", idx)
        if end_idx == -1:
            raise ValueError("Unterminated MoonSec V2 long string")
        raw = source[idx:end_idx]
        after_pos = end_idx + 2

    def try_decode_bytes(cand_bytes: bytes) -> bytes | None:
        if len(cand_bytes) < 16 + 16 * step:
            return None
        a_end = 16 + 16 * step
        amap: dict[bytes, int] = {}
        for i in range(16):
            amap[cand_bytes[16 + i * step : 16 + (i + 1) * step]] = i
        if len(amap) < 16:
            return None
        bpart = cand_bytes[a_end:]
        plen = step * 2
        if len(bpart) % plen != 0:
            return None
        res = bytearray()
        for i in range(0, len(bpart), plen):
            c0 = bpart[i : i + step]
            c1 = bpart[i + step : i + plen]
            if c0 not in amap or c1 not in amap:
                return None
            res.append((amap[c0] << 4) | amap[c1])
        return bytes(res)

    decoded = try_decode_bytes(raw.encode("utf-8"))
    if decoded is not None:
        return decoded, after_pos

    for enc in ("cp1252", "cp874"):
        try:
            cp_bytes = bytearray()
            for ch in raw:
                o = ord(ch)
                if o < 256:
                    cp_bytes.append(o)
                else:
                    cp_bytes.extend(ch.encode(enc))
            decoded = try_decode_bytes(bytes(cp_bytes))
            if decoded is not None:
                return decoded, after_pos
        except Exception:
            pass

    raw_bytes = raw.encode("utf-8")
    if len(raw_bytes) < 16 + 16 * step:
        raise ValueError("MoonSec V2 payload too short")
    alpha_end = 16 + 16 * step
    alpha_map: dict[bytes, int] = {}
    for i in range(16):
        alpha_map[raw_bytes[16 + i * step : 16 + (i + 1) * step]] = i
    body = raw_bytes[alpha_end:]
    out = bytearray()
    pair_len = step * 2
    for i in range(0, len(body) - pair_len + 1, pair_len):
        c0 = body[i : i + step]
        c1 = body[i + step : i + pair_len]
        if c0 in alpha_map and c1 in alpha_map:
            out.append((alpha_map[c0] << 4) | alpha_map[c1])
    return bytes(out), after_pos


def parse_stream_params(source: str, after_pos: int, nums: dict[str, int | float]) -> tuple[int, int]:
    tail = source[after_pos : after_pos + 400]
    tokens = tokenize_lua(tail)
    i = 0
    n = len(tokens)
    vals: list[int] = []
    while i < n and len(vals) < 2:
        if tokens[i].kind == "KW" and tokens[i].value == "local":
            if i + 2 < n and tokens[i + 1].kind == "ID" and tokens[i + 2].value == "=":
                expr_toks, next_i = split_top_level_expr(tokens, i + 3)
                v = eval_const_expr(expr_toks, nums)
                if v is not None:
                    vals.append(int(round(v)))
                i = next_i
                continue
        i += 1
    if len(vals) < 2:
        raise ValueError("Could not parse stream key and initial state")
    return vals[0], vals[1]


def parse_deserializer_params(
    source: str, deser_fn: str, nums: dict[str, int | float]
) -> tuple[int, int, dict[int, str], list[str]]:
    m = re.search(r"local\s+function\s+" + re.escape(deser_fn) + r"\s*\(\s*\)", source)
    if not m:
        raise ValueError(f"Could not find deserializer function {deser_fn}")
    sub = source[m.end() : m.end() + 4500]
    tokens = tokenize_lua(sub)

    w_val = 0
    const_mod = 4
    const_map: dict[int, str] = {}

    for idx, t in enumerate(tokens):
        if t.kind == "KW" and t.value == "local" and idx + 2 < len(tokens):
            if tokens[idx + 1].kind == "ID" and tokens[idx + 2].value == "=":
                expr_toks, _ = split_top_level_expr(tokens, idx + 3)
                v = eval_const_expr(expr_toks, nums)
                if v is not None and isinstance(v, (int, float)):
                    w_val = int(round(v))
                    break

    for idx, t in enumerate(tokens):
        if t.value == "%" and idx > 0 and idx + 1 < len(tokens) and tokens[idx - 1].kind == "ID":
            if idx >= 2 and tokens[idx - 2].value == "[":
                expr_toks, _ = split_top_level_expr(tokens, idx + 1)
                mv = eval_const_expr(expr_toks, nums)
                if isinstance(mv, (int, float)) and int(mv) >= 4:
                    const_mod = int(round(mv))
                    break

    i = 0
    n = len(tokens)
    table_end_pos = 0
    while i < n:
        if tokens[i].value == "[" and i + 2 < n:
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                if tokens[j].value == "[":
                    depth += 1
                elif tokens[j].value == "]":
                    depth -= 1
                j += 1
            if j + 3 < n and tokens[j].value == "=" and tokens[j + 1].value == "(" and tokens[j + 2].kind == "KW" and tokens[j + 2].value == "function":
                key_val = eval_const_expr(tokens[i + 1 : j - 1], nums)
                if isinstance(key_val, (int, float)):
                    k_int = int(round(key_val))
                    stack: list[str] = []
                    k = j + 2
                    while k < n:
                        tk = tokens[k]
                        if tk.kind == "KW":
                            if tk.value in ("while", "for"):
                                stack.append("loop_hdr")
                            elif tk.value in ("if", "function"):
                                stack.append(tk.value)
                            elif tk.value == "do":
                                if stack and stack[-1] == "loop_hdr":
                                    stack[-1] = "loop_body"
                                else:
                                    stack.append("do")
                            elif tk.value == "end":
                                if stack:
                                    stack.pop()
                                if not stack:
                                    break
                        k += 1
                    if k < n:
                        table_end_pos = max(table_end_pos, tokens[k].pos)
                    fn_toks = tokens[j + 2 : k + 1]
                    body = "".join(tok.value for tok in fn_toks)
                    if "not(#" in body:
                        const_map[k_int] = "bool"
                    elif "for" in body and "%" in body:
                        const_map[k_int] = "enc_str"
                    else:
                        for ti, ft in enumerate(fn_toks):
                            if ft.value == "[":
                                bdepth = 1
                                tj = ti + 1
                                while tj < len(fn_toks) and bdepth > 0:
                                    if fn_toks[tj].value == "[":
                                        bdepth += 1
                                    elif fn_toks[tj].value == "]":
                                        bdepth -= 1
                                    tj += 1
                                if tj + 1 < len(fn_toks) and fn_toks[tj].value == "(" and fn_toks[tj + 1].value == ")":
                                    r_idx = eval_const_expr(fn_toks[ti + 1 : tj - 1], nums)
                                    if r_idx == 5:
                                        const_map[k_int] = "double"
                                    elif r_idx == 6:
                                        const_map[k_int] = "str"
                                    break
                    i = k + 1
                    continue
        i += 1

    after_tbl = sub[table_end_pos:]
    sections: list[tuple[int, str]] = []
    m_np = re.search(r"[A-Za-z_]\w*\[3\]\s*=\s*[A-Za-z_]\w*\[", after_tbl)
    if m_np:
        sections.append((m_np.start(), "numparams"))
    m_pr = re.search(r"=\s*" + re.escape(deser_fn) + r"\(\)", after_tbl)
    if m_pr:
        sections.append((m_pr.start(), "protos"))
    m_co = re.search(r"%\s*[^;\n]+", after_tbl)
    if m_co:
        sections.append((m_co.start(), "consts"))
    m_in = re.search(r"\^\s*[A-Za-z_]\w*", after_tbl)
    if m_in:
        sections.append((m_in.start(), "insts"))

    sections.sort(key=lambda x: x[0])
    order = [name for _, name in sections]
    if len(order) != 4:
        order = ["numparams", "consts", "insts", "protos"]

    return w_val, const_mod, const_map, order


class StaticBytecodeReader:
    def __init__(self, data: bytes, u_val: int, l_init: int, w_val: int, const_mod: int, const_map: dict[int, str], order: list[str]):
        self.data = data
        self.pos = 0
        self.u = u_val
        self.l = l_init
        self.w = w_val
        self.const_mod = const_mod
        self.const_map = const_map
        self.order = order

    def read_u8(self) -> int:
        b = self.data[self.pos]
        self.pos += 1
        self.l = (self.l + self.u) % 256
        return (b + self.l - self.u) % 256

    def read_u16(self) -> int:
        b0 = self.data[self.pos]
        b1 = self.data[self.pos + 1]
        self.pos += 2
        self.l = (self.l + self.u * 2) % 256
        lo = (b0 + self.l - self.u * 2) % 256
        hi = (b1 + self.l - self.u) % 256
        return (hi << 8) | lo

    def read_u32(self) -> int:
        a = self.data[self.pos]
        b = self.data[self.pos + 1]
        c = self.data[self.pos + 2]
        d = self.data[self.pos + 3]
        self.pos += 4
        self.l = (self.l + self.u * 4) % 256
        v0 = (a + self.l - self.u * 4) % 256
        v1 = (b + self.l - self.u * 3) % 256
        v2 = (c + self.l - self.u * 2) % 256
        v3 = (d + self.l - self.u) % 256
        return (v3 << 24) | (v2 << 16) | (v1 << 8) | v0

    def read_double(self) -> float | int:
        lo = self.read_u32()
        hi = self.read_u32()
        raw = struct.pack("<II", lo, hi)
        val = struct.unpack("<d", raw)[0]
        if val != val:
            return 0
        if val == float("inf") or val == float("-inf"):
            return 0
        if val.is_integer():
            return int(val)
        return val

    def read_str(self) -> bytes:
        n = self.read_u32()
        if n == 0:
            return b""
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        out = bytearray()
        for b in chunk:
            out.append((b + self.l) % 256)
            self.l = (self.l + self.u) % 256
        return bytes(out)

    def read_enc_str(self) -> str:
        raw = self.read_str()
        e = 1
        out = bytearray()
        for b in raw:
            e = (e + self.w) % 256
            out.append((b + e) % 256)
        return out.decode("latin1")

    @staticmethod
    def bits(val: int, start: int, end: int | None = None) -> int:
        if end is not None:
            mask = (1 << (end - start + 1)) - 1
            return (val >> (start - 1)) & mask
        return 1 if ((val >> (start - 1)) & 1) else 0

    def read_proto(self) -> list[Any]:
        numparams = 0
        consts: dict[int, Any] = {}
        insts: list[list[Any]] = []
        raw_insts: list[tuple[int, list[Any]]] = []
        protos: dict[str, Any] = {}

        for sec in self.order:
            if sec == "numparams":
                numparams = self.read_u8()
            elif sec == "consts":
                nconsts = self.read_u32()
                for idx in range(1, nconsts + 1):
                    tag = self.read_u8()
                    kind = self.const_map.get(tag % self.const_mod)
                    if kind == "bool":
                        consts[idx] = self.read_u8() != 0
                    elif kind == "double":
                        consts[idx] = self.read_double()
                    elif kind == "str":
                        consts[idx] = self.read_str().decode("latin1")
                    elif kind == "enc_str":
                        consts[idx] = self.read_enc_str()
                    else:
                        consts[idx] = None
            elif sec == "insts":
                ninsts = self.read_u32()
                for _ in range(ninsts):
                    flags = self.read_u8()
                    if self.bits(flags, 1, 1) == 0:
                        fmt = self.bits(flags, 2, 3)
                        rk_mask = self.bits(flags, 4, 6)
                        op = self.read_u16()
                        a = self.read_u16()
                        b = None
                        c = None
                        if fmt == 0:
                            b = self.read_u16()
                            c = self.read_u16()
                        elif fmt == 1:
                            b = self.read_u32()
                        elif fmt == 2:
                            b = self.read_u32() - 65536
                        elif fmt == 3:
                            b = self.read_u32() - 65536
                            c = self.read_u16()
                        raw_insts.append((rk_mask, [op, a, b, c]))
            elif sec == "protos":
                nprotos = self.read_u32()
                for i in range(nprotos):
                    protos[str(i)] = self.read_proto()

        for rk_mask, rec in raw_insts:
            if self.bits(rk_mask, 1, 1) == 1:
                rec[1] = consts.get(rec[1])
            if self.bits(rk_mask, 2, 2) == 1:
                rec[2] = consts.get(rec[2])
            if self.bits(rk_mask, 3, 3) == 1:
                rec[3] = consts.get(rec[3])
            insts.append(rec)

        return [insts, protos, numparams]


def extract_vm_data(source: str) -> dict:
    m = END_PATTERN.search(source)
    if not m:
        raise ValueError("Could not find MoonSec V2 VM entry call")
    vm_fn = m.group(1)
    deser_fn = m.group(2)
    env_fn = m.group(3)

    nums = extract_header_nums(source)
    payload_bytes, after_pos = decode_moonsec_payload(source)
    u_val, l_init = parse_stream_params(source, after_pos, nums)
    w_val, const_mod, const_map, order = parse_deserializer_params(source, deser_fn, nums)

    reader = StaticBytecodeReader(payload_bytes, u_val, l_init, w_val, const_mod, const_map, order)
    proto = reader.read_proto()

    return {
        "proto": proto,
        "nums": nums,
        "vm_fn": vm_fn,
        "deser_fn": deser_fn,
        "env_fn": env_fn,
    }
