from __future__ import annotations
import math
from collections import Counter
from statistics import mean, stdev
from typing import Optional

from .flow import Flow


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_tls_handshake(data: bytes) -> bool:
    return (
        len(data) >= 6
        and data[0] == 0x16
        and data[1] == 0x03
        and data[2] in (0x01, 0x02, 0x03, 0x04)
    )


def extract_sni(data: bytes) -> Optional[str]:
    try:
        if len(data) < 50:
            return None
        if data[0] != 0x16 or data[5] != 0x01:
            return None

        pos = 5 + 4 + 2 + 32
        if pos >= len(data):
            return None

        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            return None

        cs_len = int.from_bytes(data[pos:pos + 2], 'big')
        pos += 2 + cs_len
        if pos + 1 > len(data):
            return None

        cm_len = data[pos]
        pos += 1 + cm_len
        if pos + 2 > len(data):
            return None

        ext_total = int.from_bytes(data[pos:pos + 2], 'big')
        pos += 2
        ext_end = pos + ext_total

        while pos + 4 <= min(ext_end, len(data)):
            ext_type = int.from_bytes(data[pos:pos + 2], 'big')
            ext_len = int.from_bytes(data[pos + 2:pos + 4], 'big')
            pos += 4
            if ext_type == 0x0000:
                if pos + 5 > len(data):
                    return None
                name_len = int.from_bytes(data[pos + 3:pos + 5], 'big')
                if pos + 5 + name_len > len(data):
                    return None
                return data[pos + 5:pos + 5 + name_len].decode('utf-8', errors='ignore')
            pos += ext_len
        return None
    except Exception:
        return None


def compute_features(flow: Flow) -> dict:
    sizes = [p.size for p in flow.packets]
    timestamps = [p.timestamp for p in flow.packets]

    iats = [
        timestamps[i + 1] - timestamps[i]
        for i in range(len(timestamps) - 1)
    ]

    fwd_bytes = sum(p.size for p in flow.packets if p.direction == 'fwd')
    rev_bytes = sum(p.size for p in flow.packets if p.direction == 'rev')
    total = fwd_bytes + rev_bytes or 1

    has_tls = False
    sni = None
    for p in flow.packets[:10]:
        if not p.payload:
            continue
        if is_tls_handshake(p.payload):
            has_tls = True
            s = extract_sni(p.payload)
            if s:
                sni = s
                break

    payloads_nonempty = [p.payload for p in flow.packets if len(p.payload) >= 16]
    if payloads_nonempty:
        entropies = [shannon_entropy(pl) for pl in payloads_nonempty]
        avg_entropy = mean(entropies)
    else:
        avg_entropy = 0.0

    avg_size = mean(sizes) if sizes else 0
    std_size = stdev(sizes) if len(sizes) > 1 else 0
    cv_size = (std_size / avg_size) if avg_size > 0 else 0

    constant_size = (
        len(sizes) >= 5
        and avg_size > 100
        and cv_size < 0.15
    )

    return {
        'proto':         flow.proto,
        'src_port':      flow.src_port,
        'dst_port':      flow.dst_port,
        'packet_count':  flow.packet_count,
        'total_bytes':   sum(sizes),
        'duration':      flow.duration,
        'avg_size':      avg_size,
        'std_size':      std_size,
        'cv_size':       cv_size,
        'avg_iat':       mean(iats) if iats else 0,
        'avg_entropy':   avg_entropy,
        'fwd_ratio':     fwd_bytes / total,
        'has_tls':       has_tls,
        'sni':           sni,
        'constant_size': constant_size,
    }
