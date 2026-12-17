import argparse
import sys
from pathlib import Path

from moonsec import deobfuscate


def main() -> int:
    parser = argparse.ArgumentParser(description="MoonSec V2 & V3 Static Deobfuscator")
    parser.add_argument("input", help="Input obfuscated Lua file or directory")
    parser.add_argument("-o", "--output", help="Output file or directory")
    parser.add_argument(
        "-v",
        "--version",
        choices=["auto", "v2", "v3"],
        default="auto",
        help="Target MoonSec version (default: auto)",
    )
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Error: Input path not found: {in_path}", file=sys.stderr)
        return 1

    if in_path.is_file():
        out_path = Path(args.output) if args.output else in_path.with_suffix(".deobf.lua")
        try:
            src = in_path.read_text(encoding="utf-8", errors="replace")
            result = deobfuscate(src, version=args.version)
            out_path.write_text(result + "\n", encoding="utf-8")
            print(f"Deobfuscated: {in_path.name} -> {out_path}")
            return 0
        except Exception as exc:
            print(f"Failed {in_path.name}: {exc}", file=sys.stderr)
            return 1

    out_dir = Path(args.output) if args.output else in_path.parent / (in_path.name + "_deobf")
    out_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(in_path.glob("*.lua"))
    ok = 0
    fail = 0
    for f in files:
        try:
            src = f.read_text(encoding="utf-8", errors="replace")
            result = deobfuscate(src, version=args.version)
            (out_dir / f.name).write_text(result + "\n", encoding="utf-8")
            ok += 1
        except Exception as exc:
            fail += 1
            print(f"Failed {f.name}: {exc}", file=sys.stderr)
    print(f"Completed: {ok} succeeded, {fail} failed out of {len(files)} files")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
