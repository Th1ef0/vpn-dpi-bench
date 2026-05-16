from __future__ import annotations
import random
from dataclasses import dataclass

import matplotlib.pyplot as plt

from ._common import section, save_fig, PROTOCOL_COLORS


VPN_PORTS = {
    1194:  'OpenVPN',
    1701:  'L2TP',
    500:   'IKEv2',
    4500:  'IKEv2/NAT-T',
    51820: 'WireGuard',
}


@dataclass
class Flow:
    proto:    str
    dst_port: int
    truth:    str


def gen_dataset(n_per_class: int = 200, evasion_share: float = 0.5) -> list[Flow]:
    random.seed(123)
    out: list[Flow] = []

    for _ in range(n_per_class):
        out.append(Flow('TCP', 443, 'HTTPS'))

    for _ in range(n_per_class):
        if random.random() < evasion_share:
            out.append(Flow('UDP', random.choice([443, 53, 8080, 4433, 5060]),
                            'WireGuard'))
        else:
            out.append(Flow('UDP', 51820, 'WireGuard'))

    for _ in range(n_per_class):
        if random.random() < evasion_share:
            out.append(Flow('TCP', random.choice([443, 80, 8443, 9999]),
                            'OpenVPN'))
        else:
            out.append(Flow('TCP', 1194, 'OpenVPN'))

    random.shuffle(out)
    return out


def predict(flow: Flow) -> str:
    return VPN_PORTS.get(flow.dst_port, 'HTTPS')


def main() -> None:
    section('Бенч 2: детектор VPN по портам')

    for evasion in (0.0, 0.5):
        print(f'\nДоля «умных» VPN-клиентов (меняют порт): {evasion:.0%}')
        flows = gen_dataset(evasion_share=evasion)

        correct = sum(1 for f in flows if predict(f) == f.truth)
        accuracy = correct / len(flows)
        print(f'  Всего потоков: {len(flows)}, accuracy = {accuracy:.1%}')

        per_class: dict[str, list[bool]] = {}
        for f in flows:
            per_class.setdefault(f.truth, []).append(predict(f) == f.truth)
        for cls, hits in per_class.items():
            recall = sum(hits) / len(hits)
            print(f'    recall {cls:<10}: {recall:.1%}')

    plot_evasion_curve()


def plot_evasion_curve() -> None:
    shares = [0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0]
    accs: list[float] = []
    recalls: dict[str, list[float]] = {'HTTPS': [], 'WireGuard': [], 'OpenVPN': []}

    for s in shares:
        flows = gen_dataset(n_per_class=400, evasion_share=s)
        correct = sum(1 for f in flows if predict(f) == f.truth)
        accs.append(correct / len(flows))

        for cls in recalls:
            hits = [predict(f) == f.truth for f in flows if f.truth == cls]
            recalls[cls].append(sum(hits) / len(hits) if hits else 0.0)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))

    ax1.plot([s * 100 for s in shares], [a * 100 for a in accs],
             marker='o', color='#d32f2f', lw=2)
    ax1.set_xlabel('Доля VPN-клиентов, меняющих порт, %')
    ax1.set_ylabel('Accuracy детектора, %')
    ax1.set_title('Деградация порт-детектора\nпри простейшем обходе')
    ax1.set_ylim(40, 105)
    ax1.grid(alpha=0.3)

    for cls, vals in recalls.items():
        ax2.plot([s * 100 for s in shares], [v * 100 for v in vals],
                 marker='o', lw=2, label=cls,
                 color=PROTOCOL_COLORS.get(cls, '#888'))
    ax2.set_xlabel('Доля «умных» VPN-клиентов, %')
    ax2.set_ylabel('Recall, %')
    ax2.set_title('Recall по классам')
    ax2.set_ylim(-5, 105)
    ax2.legend()
    ax2.grid(alpha=0.3)

    fig.suptitle('Bench 2 — Детектор VPN только по номеру порта', fontsize=13)
    fig.tight_layout()
    save_fig(fig, 'bench2_ports.png')
    plt.close(fig)


if __name__ == '__main__':
    main()
