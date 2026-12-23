"""Repository paths shared by the Python stages."""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ.get("WORK", ROOT / "work"))
SYZ = ROOT / "KernelGPT" / "syzkaller"
ASTER = ROOT / "asterinas"
KERNELGPT = ROOT / "KernelGPT"
SYZGPT = ROOT / "SyzGPT"
SYZ_BIN = SYZ / "bin"


def force_rmtree(target: Path) -> None:
    """Remove `target`, falling back to a container delete if a previous root
    Dev Container run left root-owned files on a host bind-mount.
    """
    if not target.exists():
        return
    try:
        shutil.rmtree(target)
    except PermissionError:
        image = os.environ.get("ASTER_IMAGE", "asterinas/dev:0.19.0-20261012")
        parent = target.resolve().parent
        subprocess.run(
            ["docker", "run", "--rm", "-v", f"{parent}:/mnt", image, "rm", "-rf", f"/mnt/{target.name}"],
            check=True,
        )
