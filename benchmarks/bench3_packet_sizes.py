from __future__ import annotations
from statistics import mean, stdev

import matplotlib.pyplot as plt
import numpy as np

from ._common import section, save_fig, PROTOCOL_COLORS


def gen_sizes(label: str, n: int, rng: np.random.Generator) -> list[int]:
    if label == 'WireGuard':
        return [int(x) for x in rng.choice([1400, 1404, 1408], size=n)]
    if label == 'OpenVPN':
        return [int(x) for x in rng.integers(200, 1400, size=n)]
    if label == 'Shadowsocks':
        return [int(x) for x in rng.integers(500, 1450, size=n)]
    if label == 'HTTPS':
        out = []
        for _ in range(n):
            if rng.random() < 0.7:
                out.append(int(rng.integers(800, 1500)))
            else:
                out.append(int(rng.integers(60, 350)))
        return out
    raise ValueError(label)


def main() -> None:
    section('Бенч 3: fingerprint по размерам пакетов')

    rng = np.random.default_rng(7)
    classes = ['HTTPS', 'OpenVPN', 'Shadowsocks', 'WireGuard']
    n_per_class = 500
    data = {c: gen_sizes(c, n_per_class, rng) for c in classes}

    print(f'\n{"Класс":<12} {"avg":>7} {"std":>7} {"CV":>6} {"уникальных":>11}')
    print('-' * 50)
    rows = []
    for c in classes:
        sizes = data[c]
        a = mean(sizes)
        s = stdev(sizes)
        cv = s / a if a > 0 else 0
        uniq = len(set(sizes))
        rows.append((c, a, s, cv, uniq))
        print(f'{c:<12} {a:>7.0f} {s:>7.0f} {cv:>6.2f} {uniq:>11}')

    cv_threshold = 0.20
    print(f'\nПравило DPI: CV < {cv_threshold}  =>  «туннель»')
    for c, a, s, cv, _ in rows:
        verdict = 'TUNNEL' if cv < cv_threshold else 'web/mix'
        print(f'  {c:<12} CV={cv:.2f}  =>  {verdict}')

    fig = plt.figure(figsize=(13, 7))
    gs = fig.add_gridspec(2, 3, hspace=0.4, wspace=0.3)

    ax_https = fig.add_subplot(gs[0, 0])
    ax_ovpn  = fig.add_subplot(gs[0, 1])
    ax_ss    = fig.add_subplot(gs[0, 2])
    ax_wg    = fig.add_subplot(gs[1, 0])
    ax_cv    = fig.add_subplot(gs[1, 1:])

    for ax, c in [(ax_https, 'HTTPS'), (ax_ovpn, 'OpenVPN'),
                  (ax_ss, 'Shadowsocks'), (ax_wg, 'WireGuard')]:
        ax.hist(data[c], bins=40, color=PROTOCOL_COLORS.get(c, '#888'),
                alpha=0.85, edgecolor='black', linewidth=0.3)
        ax.set_title(c, fontsize=11, weight='bold')
        ax.set_xlabel('размер пакета, байт')
        ax.set_ylabel('частота')
        ax.set_xlim(0, 1550)
        ax.grid(alpha=0.3)

    cv_vals = [r[3] for r in rows]
    cv_labels = [r[0] for r in rows]
    bars = ax_cv.barh(cv_labels, cv_vals,
                      color=[PROTOCOL_COLORS.get(c, '#888') for c in cv_labels],
                      alpha=0.85, edgecolor='black')
    ax_cv.axvline(cv_threshold, color='red', ls='--', lw=1.5,
                  label=f'порог DPI CV={cv_threshold}')
    ax_cv.set_xlabel('Coefficient of variation (std / mean)')
    ax_cv.set_title('CV размеров пакетов — туннель имеет низкий CV')
    ax_cv.legend(loc='lower right')
    ax_cv.grid(axis='x', alpha=0.3)
    for bar, v in zip(bars, cv_vals):
        ax_cv.text(v + 0.005, bar.get_y() + bar.get_height() / 2,
                   f'{v:.2f}', va='center', fontsize=10, weight='bold')

    fig.suptitle('Bench 3 — Распределение размеров пакетов по протоколам',
                 fontsize=13)
    save_fig(fig, 'bench3_packet_sizes.png')
    plt.close(fig)


if __name__ == '__main__':
    main()
