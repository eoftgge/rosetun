"""QEMU matrix package and repository paths."""

from pathlib import Path

_MATRIX_ROOT = Path(__file__).resolve().parent
VM_ROOT = _MATRIX_ROOT.parent
REPOSITORY_ROOT = VM_ROOT.parents[1]
CONFIGS = _MATRIX_ROOT / 'configs'

# Preserve the public module names and the `python -m tools.vm.matrix` entry point.
__path__[:] = [str(_MATRIX_ROOT / 'src')]
