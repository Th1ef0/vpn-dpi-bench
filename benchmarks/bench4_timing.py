from __future__ import annotations
from statistics import mean, median, stdev

import matplotlib.pyplot as plt
import numpy as np

from ._common import section, save_fig, PROTOCOL_COLORS


def gen_iats(label: str, n: int, rng: np.random.Generator) -> list[float]:
    if label == 'Interactive':
        out = []
        for _ in range(n):
            if rng.random() < 0.15:
                out.append(float(rng.exponential(2.0)))
            else:
                out.append(float(rng.exponential(0.05)))
        return out
    if label == 'Streaming':
        return [max(0.0, float(rng.normal(0.04, 0.012))) for _ in range(n)]
    if label == 'VPN tunnel':
        return [max(0.0, float(rng.normal(0.012, 0.002))) for _ in range(n)]
    raise ValueError(label)


def main() -> None:
    section('Бенч 4: inter-arrival time (IAT)')

    rng = np.random.default_rng(11)
    classes = ['Interactive', 'Streaming', 'VPN tunnel']
    n = 600
    data = {c: gen_iats(c, n, rng) for c in classes}

    print(f'\n{"Класс":<14} {"mean(ms)":>9} {"median(ms)":>11} '
          f'{"P95(ms)":>9} {"CV":>6}')
    print('-' * 55)
    stats = {}
    for c in classes:
        vals = data[c]
        m = mean(vals) * 1000
        med = median(vals) * 1000
        p95 = float(np.percentile(vals, 95)) * 1000
        cv = stdev(vals) / mean(vals) if mean(vals) > 0 else 0
        stats[c] = (m, med, p95, cv)
        print(f'{c:<14} {m:>9.2f} {med:>11.2f} {p95:>9.2f} {cv:>6.2f}')

    print('\nПравило DPI: CV(IAT) < 0.5 И median < 30 ms  =>  «равномерный поток»')
    for c, (m, med, p95, cv) in stats.items():
        suspect = cv < 0.5 and med < 30
        print(f'  {c:<14} CV={cv:.2f} median={med:.2f}ms  =>  '
              f'{"TUNNEL-like" if suspect else "interactive/burst"}')

    fig = plt.figure(figsize=(13, 7))
    gs = fig.add_gridspec(2, 3, hspace=0.45, wspace=0.3)

    for col, c in enumerate(classes):
        ax = fig.add_subplot(gs[0, col])
        vals_ms = [v * 1000 for v in data[c]]
        upper = float(np.percentile(vals_ms, 99))
        ax.hist(vals_ms, bins=50, range=(0, max(upper, 1)),
                color=PROTOCOL_COLORS.get(c, '#3949ab'),
                alpha=0.85, edgecolor='black', linewidth=0.3)
        ax.set_title(c, weight='bold')
        ax.set_xlabel('IAT, ms')
        ax.set_ylabel('частота')
        ax.grid(alpha=0.3)

    ax_trace = fig.add_subplot(gs[1, 0:2])
    for c in classes:
        cum = np.cumsum(data[c][:120])
        ax_trace.plot(cum, range(len(cum)),
                      label=c, lw=1.8,
                      color=PROTOCOL_COLORS.get(c, '#3949ab'))
    ax_trace.set_xlabel('Время, с (накопленное)')
    ax_trace.set_ylabel('Номер пакета')
    ax_trace.set_title('Трасса первых 120 пакетов — крутизна = пропускная способность')
    ax_trace.legend()
    ax_trace.grid(alpha=0.3)

    ax_cv = fig.add_subplot(gs[1, 2])
    for c, (m, med, p95, cv) in stats.items():
        ax_cv.scatter(med, cv, s=200,
                      color=PROTOCOL_COLORS.get(c, '#3949ab'),
                      edgecolor='black', label=c, zorder=3)
        ax_cv.annotate(c, (med, cv),
                       textcoords='offset points', xytext=(8, 6),
                       fontsize=9)
    ax_cv.axhline(0.5, color='red', ls='--', lw=1)
    ax_cv.axvline(30,  color='red', ls='--', lw=1)
    ax_cv.fill_between([0, 30], 0, 0.5, color='red', alpha=0.08)
    ax_cv.set_xlabel('median IAT, ms')
    ax_cv.set_ylabel('CV(IAT)')
    ax_cv.set_title('Зона «равномерного потока»\n(красным — туннельный шаблон)')
    ax_cv.set_xscale('log')
    ax_cv.set_yscale('log')
    ax_cv.grid(alpha=0.3, which='both')

    fig.suptitle('Bench 4 — IAT-сигнатуры разных типов трафика', fontsize=13)
    save_fig(fig, 'bench4_timing.png')
    plt.close(fig)


if __name__ == '__main__':
    main()
