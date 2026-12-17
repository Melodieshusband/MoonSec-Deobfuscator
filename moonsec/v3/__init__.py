from .federal_v3 import deobfuscate_federal_v3, is_federal_v3
from .v3_extractor import extract_v3_data
from .v3_lifter import detect_v3_context, inst_field, lift_v3_proto
from .v3_vm_parser import extract_v3_handlers

__all__ = ["deobfuscate_v3", "is_federal_v3"]


def _max_opcode_in_proto(proto) -> int:
    m = 0
    if isinstance(proto, list):
        insts = proto[0] if len(proto) > 0 and isinstance(proto[0], list) else []
        for inst in insts:
            op = inst_field(inst, 1)
            if isinstance(op, (int, float)) and int(op) > m:
                m = int(op)
        children = proto[1] if len(proto) > 1 else []
        iter_children = children.values() if isinstance(children, dict) else (children if isinstance(children, list) else [])
        for ch in iter_children:
            cm = _max_opcode_in_proto(ch)
            if cm > m:
                m = cm
    return m


def deobfuscate_v3(source: str) -> str:
    if is_federal_v3(source):
        return deobfuscate_federal_v3(source)
    data = extract_v3_data(source)
    proto = data["proto"]
    c_table = data["c_table"]
    field_vars = data["field_vars"]
    max_op = max(63, _max_opcode_in_proto(proto))
    handlers, meta = extract_v3_handlers(source, data["deser_start"], c_table, max_op=max_op)
    ctx = detect_v3_context(source, meta, field_vars, c_table)
    return lift_v3_proto(proto, handlers, ctx)
