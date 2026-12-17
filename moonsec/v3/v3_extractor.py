import re
import struct
from typing import Any


def unescape_lua_str(raw: str, quote: str) -> bytes:
    if quote == "[":
        return raw.encode("latin1", errors="replace")
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append(10)
                i += 2
            elif nxt == "r":
                out.append(13)
                i += 2
            elif nxt == "t":
                out.append(9)
                i += 2
            elif nxt == "a":
                out.append(7)
                i += 2
            elif nxt == "b":
                out.append(8)
                i += 2
            elif nxt == "f":
                out.append(12)
                i += 2
            elif nxt == "v":
                out.append(11)
                i += 2
            elif nxt in ("\\", "'", '"'):
                out.append(ord(nxt))
                i += 2
            elif nxt == "x" and i + 3 < n:
                try:
                    out.append(int(raw[i + 2 : i + 4], 16))
                    i += 4
                except ValueError:
                    out.append(ord(nxt))
                    i += 2
            elif nxt.isdigit():
                j = i + 1
                while j < n and j < i + 4 and raw[j].isdigit():
                    j += 1
                val = int(raw[i + 1 : j])
                out.append(val % 256)
                i = j
            elif nxt == "\n":
                out.append(10)
                i += 2
            else:
                out.append(ord(nxt))
                i += 2
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    return bytes(out)


def extract_lua_string_literal(source: str, start_quote_idx: int) -> tuple[bytes, int]:
    ch = source[start_quote_idx]
    if ch in ("'", '"'):
        i = start_quote_idx + 1
        n = len(source)
        while i < n:
            if source[i] == "\\":
                i += 2
            elif source[i] == ch:
                return unescape_lua_str(source[start_quote_idx + 1 : i], ch), i + 1
            else:
                i += 1
        raise ValueError("Unterminated string literal")
    if ch == "[":
        eq = 0
        j = start_quote_idx + 1
        while j < len(source) and source[j] == "=":
            eq += 1
            j += 1
        if j < len(source) and source[j] == "[":
            close = "]" + ("=" * eq) + "]"
            end = source.find(close, j + 1)
            if end == -1:
                raise ValueError("Unterminated long string")
            inner = source[j + 1 : end]
            if inner.startswith("\r\n"):
                inner = inner[2:]
            elif inner.startswith("\n"):
                inner = inner[1:]
            return inner.encode("utf-8"), end + len(close)
    raise ValueError("Expected string literal")


def decode_v3_cipher(raw_bytes: bytes, key: int) -> bytes:
    if len(raw_bytes) < 16:
        raise ValueError("V3 cipher payload too short")
    alpha = raw_bytes[:16]
    amap = {alpha[i]: i for i in range(16)}
    out = bytearray()
    t = key & 0xFF
    n = len(raw_bytes)
    i = 16
    while i + 1 < n:
        c0 = amap.get(raw_bytes[i], 0)
        c1 = amap.get(raw_bytes[i + 1], 0)
        out.append(((c0 << 4) + c1 + t) & 0xFF)
        t = (t + key) & 0xFF
        i += 2
    return bytes(out)


def parse_t_blob(blob: bytes, c_table: dict[str, Any]) -> None:
    pos = 0
    n = len(blob)

    def read_s(ln: int) -> str:
        nonlocal pos
        s = blob[pos : pos + ln].decode("latin1")
        pos += ln
        return s

    while pos < n:
        tag = blob[pos]
        pos += 1
        if tag == 5:
            break
        if pos >= n:
            break
        elen = blob[pos]
        pos += 1
        val_s = read_s(elen)
        val: Any = val_s
        if tag == 2:
            try:
                fv = float(val_s)
                val = int(fv) if fv.is_integer() else fv
            except ValueError:
                val = val_s
        elif tag == 3:
            val = val_s != "\x00"
        elif tag == 0:
            if pos < n:
                slen = blob[pos]
                pos += 1
                sub_s = read_s(slen)
                val = f"{val_s}.{sub_s}"
        if pos + 8 <= n:
            name = read_s(8)
            c_table[name] = val


def extract_c_table(source: str, limit_pos: int) -> dict[str, Any]:
    c_table: dict[str, Any] = {}
    head = source[:limit_pos]

    m_f = re.search(r'[A-Za-z_]\w*="(\\4\\8[^"]+)"', head)
    if m_f:
        raw_blob = unescape_lua_str(m_f.group(1), '"')
        parse_t_blob(raw_blob, c_table)

    for m in re.finditer(r"\b[A-Za-z_]\w*\(\s*[A-Za-z_]\w*\(\s*(\d+|0x[0-9a-fA-F]+)\s*,\s*(['\"\[])", head):
        key = int(m.group(1), 0)
        q_idx = m.start(2)
        raw_bytes, _ = extract_lua_string_literal(head, q_idx)
        dec = decode_v3_cipher(raw_bytes, key)
        parse_t_blob(dec, c_table)

    return c_table


def parse_v3_deser_order(source: str, deser_name: str, deser_start: int, c_table: dict[str, Any] | None = None) -> list[str]:
    sub = source[deser_start : deser_start + 3500]
    m_ret = re.search(r"local\s+([A-Za-z_]\w*)\s*=\s*\{[^}]*nil[^}]*\}", sub)
    proto_var = m_ret.group(1) if m_ret else None
    sections: list[tuple[int, str]] = []
    m_co = re.search(r"local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\)\s*;?\s*local\s+[A-Za-z_]\w*\s*=\s*\{\}\s*;?\s*for\s+", sub)
    if m_co:
        sections.append((m_co.start(), "consts"))
    m_pr = re.search(r"=\s*" + re.escape(deser_name) + r"\(\)", sub)
    if m_pr:
        sections.append((m_pr.start(), "protos"))
    m_in = re.search(
        r"for\s+[A-Za-z_]\w*\s*=\s*(?:1|[A-Za-z_]\w*\.[A-Za-z_]\w*)\s*,\s*[A-Za-z_]\w*\(\)\s*do\s*local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\)",
        sub,
    )
    if m_in:
        sections.append((m_in.start(), "insts"))
    if proto_var:
        m_np = re.search(re.escape(proto_var) + r"\[(?:3|[A-Za-z_]\w*\.[A-Za-z_]\w*)\]\s*=\s*[A-Za-z_]\w*\(\)", sub)
    else:
        m_np = re.search(r"\[3\]\s*=\s*[A-Za-z_]\w*\(\)", sub)
    if m_np:
        sections.append((m_np.start(), "numparams"))
    sections.sort(key=lambda x: x[0])
    order = [name for _, name in sections]
    if len(order) != 4:
        return ["consts", "protos", "insts", "numparams"]
    return order


def parse_v3_const_tags(source: str, deser_start: int, c_table: dict[str, Any]) -> dict[int, str]:
    sub = source[deser_start : deser_start + 1500]
    tag_map: dict[int, str] = {}

    def eval_tok(expr: str) -> int | None:
        expr = expr.strip().strip("()")
        if expr.startswith("0x") or expr.isdigit() or (expr.startswith("-") and expr[1:].isdigit()):
            return int(expr, 0)
        if "." in expr:
            k = expr.split(".")[-1]
            v = c_table.get(k)
            if isinstance(v, (int, float)):
                return int(v)
        return None

    m_blk = re.search(r"if\s*\(?[A-Za-z_]\w*==(.+?)end;\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\]=", sub, re.DOTALL)
    if m_blk:
        blk = m_blk.group(1)
        parts = re.split(r"\belseif\b", blk)
        for idx, p in enumerate(parts):
            if idx == 0:
                m_cond = re.match(r"\s*(.+?)\)?\s*then\s*(.+)", p, re.DOTALL)
            else:
                m_cond = re.match(r"\s*\(?[A-Za-z_]\w*==(.+?)\)?\s*then\s*(.+)", p, re.DOTALL)
            if not m_cond:
                continue
            tv = eval_tok(m_cond.group(1))
            body = m_cond.group(2)
            if tv is not None:
                if "~=" in body:
                    tag_map[tv] = "bool"
                elif ".(" in body or "and" in body:
                    tag_map[tv] = "double"
                else:
                    tag_map[tv] = "str"
    if len(tag_map) != 3:
        return {0: "str", 1: "bool", 3: "double"}
    return tag_map


class V3BytecodeReader:
    def __init__(self, data: bytes, order: list[str], tag_map: dict[int, str]):
        self.data = data
        self.pos = 0
        self.order = order
        self.tag_map = tag_map

    def read_u8(self) -> int:
        if self.pos >= len(self.data):
            raise IndexError("EOF in read_u8")
        v = self.data[self.pos]
        self.pos += 1
        return v

    def read_u16(self) -> int:
        if self.pos + 2 > len(self.data):
            raise IndexError("EOF in read_u16")
        v = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return v

    def read_u32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise IndexError("EOF in read_u32")
        v = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def read_double(self) -> float | int:
        if self.pos + 8 > len(self.data):
            raise IndexError("EOF in read_double")
        v = struct.unpack_from("<d", self.data, self.pos)[0]
        self.pos += 8
        if v != v or v == float("inf") or v == float("-inf"):
            return 0
        if v.is_integer():
            return int(v)
        return v

    def read_str(self) -> str:
        n = self.read_u32()
        if n == 0:
            return ""
        if n > len(self.data) - self.pos:
            raise IndexError("EOF in read_str")
        s = self.data[self.pos : self.pos + n].decode("latin1")
        self.pos += n
        return s

    @staticmethod
    def bits(val: int, start: int, end: int | None = None) -> int:
        if end is not None:
            mask = (1 << (end - start + 1)) - 1
            return (val >> (start - 1)) & mask
        return 1 if ((val >> (start - 1)) & 1) else 0

    def read_proto(self, depth: int = 0) -> list[Any]:
        if depth > 64:
            raise RecursionError("Max proto depth exceeded")
        numparams = 0
        consts: dict[int, Any] = {}
        raw_insts: list[tuple[int, list[Any]]] = []
        protos: dict[str, Any] = {}

        for sec in self.order:
            if sec == "consts":
                nconsts = self.read_u32()
                if nconsts > 200000:
                    raise ValueError("Invalid nconsts")
                for idx in range(1, nconsts + 1):
                    t = self.read_u8()
                    kind = self.tag_map.get(t)
                    if kind == "bool":
                        consts[idx] = self.read_u8() != 0
                    elif kind == "double":
                        consts[idx] = self.read_double()
                    elif kind == "str":
                        consts[idx] = self.read_str()
                    else:
                        consts[idx] = None
            elif sec == "protos":
                nprotos = self.read_u32()
                if nprotos > 50000:
                    raise ValueError("Invalid nprotos")
                for i in range(nprotos):
                    protos[str(i)] = self.read_proto(depth + 1)
            elif sec == "insts":
                ninsts = self.read_u32()
                if ninsts > 500000:
                    raise ValueError("Invalid ninsts")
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
            elif sec == "numparams":
                numparams = self.read_u8()

        insts: list[list[Any]] = []
        for rk_mask, rec in raw_insts:
            if self.bits(rk_mask, 1, 1) == 1:
                rec[1] = consts.get(rec[1])
            if self.bits(rk_mask, 2, 2) == 1:
                rec[2] = consts.get(rec[2])
            if self.bits(rk_mask, 3, 3) == 1:
                rec[3] = consts.get(rec[3])
            insts.append(rec)

        return [insts, protos, numparams]


def solve_v3_bytecode(raw_bytes: bytes, order: list[str], tag_map: dict[int, str]) -> list[Any]:
    head_slice = raw_bytes[: 16 + 128]
    for key in range(256):
        head_dec = decode_v3_cipher(head_slice, key)
        if len(head_dec) >= 4:
            first_u32 = struct.unpack_from("<I", head_dec, 0)[0]
            if order[0] == "consts" and first_u32 > 200000:
                continue
            if order[0] == "protos" and first_u32 > 50000:
                continue
            if order[0] == "insts" and first_u32 > 500000:
                continue
        dec = decode_v3_cipher(raw_bytes, key)
        reader = V3BytecodeReader(dec, order, tag_map)
        try:
            proto = reader.read_proto()
            if reader.pos == len(dec):
                return proto
        except Exception:
            continue
    raise ValueError("Could not find valid MoonSec V3 bytecode key")


def extract_v3_data(source: str) -> dict[str, Any]:
    m_pay = re.search(
        r"local\s+[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\(\s*[A-Za-z_]\w*\s*,\s*(['\"\[])",
        source,
    )
    if not m_pay:
        raise ValueError("Could not find MoonSec V3 bytecode payload call")

    c_table = extract_c_table(source, m_pay.start())
    raw_bytes, after_pos = extract_lua_string_literal(source, m_pay.start(1))

    m_deser = re.search(
        r"local\s+function\s+([A-Za-z_]\w*)\(\)\s*local\s+[A-Za-z_]\w*=\{\};local\s+[A-Za-z_]\w*=\{\};",
        source[after_pos:],
    )
    if not m_deser:
        raise ValueError("Could not find MoonSec V3 deserializer")
    deser_name = m_deser.group(1)
    deser_start = after_pos + m_deser.start()

    order = parse_v3_deser_order(source, deser_name, deser_start)
    tag_map = parse_v3_const_tags(source, deser_start, c_table)
    proto = solve_v3_bytecode(raw_bytes, order, tag_map)

    field_vars = extract_v3_field_vars(source, m_pay.start(), c_table)

    return {
        "proto": proto,
        "c_table": c_table,
        "field_vars": field_vars,
        "deser_start": deser_start,
    }


def extract_v3_field_vars(source: str, pay_pos: int, c_table: dict[str, Any]) -> dict[str, int]:
    pre = source[max(0, pay_pos - 600) : pay_pos]
    fvars: dict[str, int] = {}
    for m in re.finditer(r"local\s+([A-Za-z_]\w*)\s*=\s*([^;\n]+);", pre):
        name = m.group(1)
        expr = m.group(2).strip()
        if expr.isdigit():
            fvars[name] = int(expr)
        elif "." in expr:
            k = expr.split(".")[-1].strip()
            if k in c_table and isinstance(c_table[k], (int, float)):
                fvars[name] = int(c_table[k])
    return fvars
