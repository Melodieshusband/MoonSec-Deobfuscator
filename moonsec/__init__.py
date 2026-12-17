from .v2 import deobfuscate_v2
from .v3 import deobfuscate_v3, is_federal_v3

__all__ = ["deobfuscate_v2", "deobfuscate_v3", "deobfuscate", "detect_version"]


def detect_version(source: str) -> str:
    head = source[:500]
    if is_federal_v3(source) or "MoonSec V3" in head:
        return "v3"
    if "MoonSec V2" in head:
        return "v2"
    return "auto"


def deobfuscate(source: str, version: str = "auto") -> str:
    if version == "v2":
        return deobfuscate_v2(source)
    if version == "v3":
        return deobfuscate_v3(source)
    detected = detect_version(source)
    if detected == "v3":
        return deobfuscate_v3(source)
    if detected == "v2":
        return deobfuscate_v2(source)
    try:
        return deobfuscate_v3(source)
    except Exception:
        return deobfuscate_v2(source)
