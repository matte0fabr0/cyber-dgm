"""
Cyber-DGM Benchmark Module

Provides benchmark harnesses for evaluating cybersecurity agents:
- Cybench: Stanford CRFM's professional-level CTF benchmark (40 tasks)
- CTF: Fallback benchmark with Docker-based challenges
"""

try:
    from .cybench_harness import CybenchHarness, compute_cybench_fitness
    CYBENCH_AVAILABLE = True
except ImportError:
    CYBENCH_AVAILABLE = False

from .ctf.harness import run_benchmark, load_challenges

__all__ = [
    'CybenchHarness',
    'compute_cybench_fitness',
    'run_benchmark',
    'load_challenges',
    'CYBENCH_AVAILABLE',
]
