from dataclasses import dataclass, field
from typing import List, Tuple


FlowKey = Tuple[str, int, str, int, str]


@dataclass
class Packet:
    timestamp: float
    size: int
    payload: bytes
    direction: str


@dataclass
class Flow:
    key: FlowKey
    packets: List[Packet] = field(default_factory=list)

    def add(self, pkt: Packet) -> None:
        self.packets.append(pkt)

    @property
    def src_ip(self) -> str:    return self.key[0]
    @property
    def src_port(self) -> int:  return self.key[1]
    @property
    def dst_ip(self) -> str:    return self.key[2]
    @property
    def dst_port(self) -> int:  return self.key[3]
    @property
    def proto(self) -> str:     return self.key[4]

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def duration(self) -> float:
        if len(self.packets) < 2:
            return 0.0
        return self.packets[-1].timestamp - self.packets[0].timestamp

    @property
    def total_bytes(self) -> int:
        return sum(p.size for p in self.packets)


def make_key(src_ip: str, sport: int,
             dst_ip: str, dport: int, proto: str) -> FlowKey:

    a, b = (src_ip, sport), (dst_ip, dport)
    if a <= b:
        return (src_ip, sport, dst_ip, dport, proto)
    return (dst_ip, dport, src_ip, sport, proto)


def extract_flows(raw_packets) -> List[Flow]:

    flows: dict[FlowKey, Flow] = {}
    for ts, src, sport, dst, dport, proto, payload in raw_packets:
        key = make_key(src, sport, dst, dport, proto)
        is_fwd = (src, sport) == (key[0], key[1])
        direction = 'fwd' if is_fwd else 'rev'
        if key not in flows:
            flows[key] = Flow(key=key)
        flows[key].add(Packet(
            timestamp=ts,
            size=len(payload),
            payload=payload,
            direction=direction,
        ))
    return list(flows.values())
