<div align="center">

# 🌙 MoonSec Static Deobfuscator

**Static deobfuscator for MoonSec V2 and MoonSec V3 protected Lua / Luau scripts**

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Execution](https://img.shields.io/badge/runs%20the%20script-never-success)
![Targets](https://img.shields.io/badge/targets-MoonSec%20V2%20%7C%20MoonSec%20V3%20%7C%20Federal%239999-blue)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)

[Overview](#-overview) •
[Supported Versions](#-supported-versions) •
[How It Works](#-how-it-works) •
[Quick Start](#-quick-start) •
[Project Structure](#-project-structure)

</div>

---

## ✨ Overview

MoonSec Static Deobfuscator takes a script protected by **MoonSec V2** or **MoonSec V3** and reconstructs readable Lua source code **without ever executing the protected script**.

- **Static Analysis**: No Lua or Luau runtime execution — safe to run on untrusted scripts.
- **Zero External Dependencies**: Pure Python using only the standard library.
- **Unified CLI & Auto-Detection**: Automatically detects MoonSec V2, standard MoonSec V3, and legacy MoonSec V3 (`Federal#9999` / `fxss_`), or lets you force a version manually.
- **Full Lifting & Decompilation**: Reconstructs expressions, locals, control flow (`if`/`elseif`/`else`), loops, closures, and table constructors instead of dumping runtime calls.

## 🧪 Supported Versions

| MoonSec Version | Status | Notes |
|---|---|---|
| **MoonSec V2** | ✅ Supported | Constant folding, bytecode extraction, BST handler lifting |
| **MoonSec V3** (standard) | ✅ Supported | Custom base decoding, LZW/XOR payload recovery, `c_table` resolution |
| **MoonSec V3** (`Federal#9999` / `fxss_`) | ✅ Supported | Legacy base-36 LZW + XOR deserializer and `fxss_` VM wrapper |

## 🔧 How It Works

```text
 input.lua
    │
    ▼
 detect version ──► MoonSec V2 / MoonSec V3 / Federal#9999
    │
    ▼
 extract payload ──► decode strings & constants ──► deserialize protos & instructions
    │
    ▼
 parse VM dispatch BST ──► normalize & classify opcode handlers
    │
    ▼
 lift instructions to IR ──► decompile control flow & expressions
    │
    ▼
 output.deobf.lua
```

1. **Version detection** — inspects the script header and VM wrapper signatures to route to the V2, V3, or legacy `Federal#9999` pipeline.
2. **Static payload recovery** — parses and evaluates constant expressions, custom base/LZW/XOR decoders, and the bytecode deserializer in Python to recover prototypes, constants, and instructions.
3. **VM handler analysis** — tokenizes the VM dispatch loop and walks the `if`/`elseif` binary search tree to map every numeric opcode to its handler body.
4. **Lifting & decompilation** — translates VM instructions into an intermediate representation (`IR`) and decompiles registers, branches, loops, and nested closures back into clean Lua.

## 🚀 Quick Start

**Requirements:** Python 3.10+ — no third-party dependencies.

```bash
git clone https://github.com/Melodieshusband/MoonSec-Deobfuscator.git
cd MoonSec-Deobfuscator

python deobfuscate.py input.lua
```

If `-o` is omitted, the output is written next to the input file as `input.deobf.lua`.

### Usage

```bash
python deobfuscate.py <input> [-o OUTPUT] [-v {auto,v2,v3}]
```

| Example | What it does |
|---|---|
| `python deobfuscate.py input.lua` | Auto-detect version, write to `input.deobf.lua` |
| `python deobfuscate.py input.lua -o out.lua` | Auto-detect version, write to `out.lua` |
| `python deobfuscate.py input.lua -v v2 -o out.lua` | Force MoonSec V2 pipeline |
| `python deobfuscate.py input.lua -v v3 -o out.lua` | Force MoonSec V3 pipeline (including `Federal#9999`) |
| `python deobfuscate.py ./samples -o ./out` | Batch-deobfuscate all `.lua` files in a directory |

### Python API

```python
from moonsec import deobfuscate, deobfuscate_v2, deobfuscate_v3

with open("script.lua", "r", encoding="utf-8") as f:
    source = f.read()

lua_code = deobfuscate(source)
```

## 📁 Project Structure

```text
moonsec-deobfuscator/
├── deobfuscate.py          # Unified CLI entrypoint
├── .gitignore
├── LICENSE
├── README.md
└── moonsec/
    ├── __init__.py         # Version detection and unified API
    ├── lua_decompiler.py   # Shared IR-to-Lua decompiler
    ├── v2/                 # MoonSec V2 static pipeline
    │   ├── __init__.py
    │   ├── extractor.py
    │   ├── vm_parser.py
    │   └── lifter.py
    └── v3/                 # MoonSec V3 static pipeline
        ├── __init__.py
        ├── v3_extractor.py
        ├── v3_vm_parser.py
        ├── v3_lifter.py
        └── federal_v3.py   # Legacy MoonSec V3 (Federal#9999 / fxss_)
```

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).

## ⚠️ Disclaimer

This tool is intended for educational purposes, security research, and safely analyzing obfuscated Lua scripts without execution.
