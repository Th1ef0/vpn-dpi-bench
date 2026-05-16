from __future__ import annotations
import math
import sys
from collections import Counter
from pathlib import Path


if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass


OUTPUT_DIR = Path(__file__).parent / 'output'
OUTPUT_DIR.mkdir(exist_ok=True)


PROTOCOL_COLORS = {
    'HTTP':        '#4caf50',
    'HTTPS':       '#2e7d32',
    'DNS':         '#03a9f4',
    'Text':        '#ffb300',
    'WireGuard':   '#d32f2f',
    'OpenVPN':     '#c62828',
    'Shadowsocks': '#8e24aa',
    'Random':      '#6d4c41',
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def section(title: str) -> None:
    bar = '=' * 60
    print(f'\n{bar}\n  {title}\n{bar}')


def save_fig(fig, name: str) -> Path:
    path = OUTPUT_DIR / name
    fig.savefig(path, dpi=140, bbox_inches='tight')
    print(f'  -> график сохранён: {path}')
    return path
