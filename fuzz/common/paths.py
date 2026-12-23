"""Repository paths shared by the Python stages."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ.get("WORK", ROOT / "work"))
SYZ = ROOT / "KernelGPT" / "syzkaller"
ASTER = ROOT / "asterinas"
KERNELGPT = ROOT / "KernelGPT"
SYZGPT = ROOT / "SyzGPT"
SYZ_BIN = SYZ / "bin"
