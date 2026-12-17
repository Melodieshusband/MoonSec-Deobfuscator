from .extractor import extract_vm_data
from .lifter import detect_vm_context, inst_field, lift_proto
from .vm_parser import extract_opcode_handlers

__all__ = ["deobfuscate_v2"]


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


def deobfuscate_v2(source: str) -> str:
    data = extract_vm_data(source)
    proto = data["proto"]
    nums = data["nums"]
    max_op = max(255, _max_opcode_in_proto(proto))
    handlers, meta = extract_opcode_handlers(source, nums, max_op=max_op)
    meta["vm_fn"] = data.get("vm_fn", "")
    ctx = detect_vm_context(source, meta, nums)
    return lift_proto(proto, handlers, ctx)
