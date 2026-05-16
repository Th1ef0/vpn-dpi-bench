from __future__ import annotations
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt


COLORS = {
    'HTTPS':       '#2e7d32',
    'WireGuard':   '#d32f2f',
    'OpenVPN':     '#c62828',
    'Shadowsocks': '#8e24aa',
    'Unknown':     '#9e9e9e',
}


OUTPUT_DIR = Path(__file__).parent / 'output'
OUTPUT_DIR.mkdir(exist_ok=True)


DEMO_PORT_TO_TRUTH = {
    443:   'HTTPS',
    51820: 'WireGuard',
    1194:  'OpenVPN',
    8388:  'Shadowsocks',
    9999:  'Shadowsocks',
    12345: 'Shadowsocks',
}


def infer_demo_truth(feats: dict) -> str | None:
    for port in (feats['dst_port'], feats['src_port']):
        if port in DEMO_PORT_TO_TRUTH:
            return DEMO_PORT_TO_TRUTH[port]
    return None


def print_extended_stats(results) -> None:
    if not results:
        return

    labels  = [r[0] for r in results]
    confs   = [r[1] for r in results]
    feats_l = [r[3] for r in results]

    counter = Counter(labels)
    total = len(results)

    print('=== Расширенная статистика ===')
    print(f'Всего потоков:       {total}')
    print(f'Средняя уверенность: {sum(confs) / total:.2f}')
    print(f'Уникальных протоколов: {len(counter)}')

    avg_entropy_overall = sum(f['avg_entropy'] for f in feats_l) / total
    print(f'Средняя энтропия:    {avg_entropy_overall:.2f} бит/байт')

    print('\nПо протоколам:')
    print(f'  {"protocol":<12} {"flows":>5} {"avg.size":>9} '
          f'{"avg.ent":>8} {"avg.conf":>9}')
    print('  ' + '-' * 46)
    for lbl in sorted(counter, key=lambda x: -counter[x]):
        group = [r for r in results if r[0] == lbl]
        avg_size = sum(r[3]['avg_size']    for r in group) / len(group)
        avg_ent  = sum(r[3]['avg_entropy'] for r in group) / len(group)
        avg_conf = sum(r[1] for r in group) / len(group)
        print(f'  {lbl:<12} {len(group):>5} {avg_size:>9.0f} '
              f'{avg_ent:>8.2f} {avg_conf:>9.2f}')


def print_accuracy(results) -> tuple[float, dict] | None:
    truthed = []
    for label, conf, flow, feats in results:
        truth = infer_demo_truth(feats)
        if truth is not None:
            truthed.append((truth, label))

    if not truthed:
        return None

    correct = sum(1 for t, p in truthed if t == p)
    accuracy = correct / len(truthed)

    confusion: dict[tuple[str, str], int] = {}
    for t, p in truthed:
        confusion[(t, p)] = confusion.get((t, p), 0) + 1

    print()
    print('=== Accuracy (на demo-данных с известной правдой) ===')
    print(f'Размечено потоков: {len(truthed)}')
    print(f'Совпало:           {correct}')
    print(f'Accuracy:          {accuracy:.1%}')

    truths = sorted({t for t, _ in truthed})
    preds  = sorted({p for _, p in truthed} | set(truths))
    print('\nConfusion matrix (строка = правда, столбец = предсказание):')
    header = '          ' + ' '.join(f'{p:>11}' for p in preds)
    print(header)
    for t in truths:
        row = '  ' + f'{t:<8}' + ' '.join(
            f'{confusion.get((t, p), 0):>11}' for p in preds
        )
        print(row)

    return accuracy, confusion


def plot_all(results, out_prefix: str = 'detector') -> list[Path]:
    if not results:
        return []
    paths = []
    paths.append(_plot_protocol_distribution(results, out_prefix))
    paths.append(_plot_entropy_hist(results, out_prefix))
    paths.append(_plot_size_vs_iat(results, out_prefix))

    acc = print_accuracy(results)
    if acc is not None:
        _, confusion = acc
        paths.append(_plot_confusion(confusion, out_prefix))
    return paths


def _save(fig, name: str) -> Path:
    path = OUTPUT_DIR / name
    fig.savefig(path, dpi=140, bbox_inches='tight')
    plt.close(fig)
    print(f'  -> график сохранён: {path}')
    return path


def _plot_protocol_distribution(results, prefix: str) -> Path:
    labels = [r[0] for r in results]
    counter = Counter(labels)
    names = sorted(counter, key=lambda x: -counter[x])
    counts = [counter[n] for n in names]
    colors = [COLORS.get(n, '#888') for n in names]

    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.bar(names, counts, color=colors, alpha=0.85, edgecolor='black')
    ax.set_ylabel('Число потоков')
    ax.set_title('Распределение детектированных протоколов')
    ax.grid(axis='y', alpha=0.3)
    for bar, c in zip(bars, counts):
        ax.text(bar.get_x() + bar.get_width() / 2, c + max(counts) * 0.01,
                str(c), ha='center', fontsize=10, weight='bold')
    fig.tight_layout()
    return _save(fig, f'{prefix}_protocols.png')


def _plot_entropy_hist(results, prefix: str) -> Path:
    by_label: dict[str, list[float]] = {}
    for label, _conf, _flow, feats in results:
        by_label.setdefault(label, []).append(feats['avg_entropy'])

    fig, ax = plt.subplots(figsize=(9, 4.5))
    for lbl, vals in by_label.items():
        ax.hist(vals, bins=20, alpha=0.55, label=f'{lbl} (n={len(vals)})',
                color=COLORS.get(lbl, '#888'), edgecolor='black', linewidth=0.3)
    ax.axvline(7.5, color='red', ls='--', lw=1.5, label='порог «шифр» H=7.5')
    ax.set_xlabel('Энтропия Шеннона, бит/байт')
    ax.set_ylabel('Число потоков')
    ax.set_title('Распределение энтропии по детектированным потокам')
    ax.legend(loc='upper left', fontsize=9)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    return _save(fig, f'{prefix}_entropy.png')


def _plot_size_vs_iat(results, prefix: str) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5.5))
    seen: set[str] = set()
    for label, _conf, _flow, feats in results:
        c = COLORS.get(label, '#888')
        legend = label if label not in seen else None
        seen.add(label)
        ax.scatter(feats['avg_size'], feats['avg_iat'] * 1000,
                   s=feats['packet_count'] * 2 + 20,
                   color=c, alpha=0.65, edgecolor='black',
                   linewidth=0.5, label=legend)
    ax.set_xscale('log')
    ax.set_yscale('log')
    ax.set_xlabel('Средний размер пакета, байт')
    ax.set_ylabel('Средний IAT, мс')
    ax.set_title('Признаковое пространство потоков (размер пакета × IAT)\n'
                 '— размер точки пропорционален числу пакетов')
    ax.grid(alpha=0.3, which='both')
    ax.legend(loc='upper right')
    fig.tight_layout()
    return _save(fig, f'{prefix}_size_iat.png')


def _plot_confusion(confusion: dict[tuple[str, str], int], prefix: str) -> Path:
    truths = sorted({t for t, _ in confusion})
    preds  = sorted({p for _, p in confusion} | set(truths))

    matrix = [[confusion.get((t, p), 0) for p in preds] for t in truths]

    fig, ax = plt.subplots(figsize=(6.5, 5))
    im = ax.imshow(matrix, cmap='Greens', aspect='auto')

    ax.set_xticks(range(len(preds)))
    ax.set_xticklabels(preds, rotation=30, ha='right')
    ax.set_yticks(range(len(truths)))
    ax.set_yticklabels(truths)
    ax.set_xlabel('Предсказание детектора')
    ax.set_ylabel('Истинный протокол')
    ax.set_title('Confusion matrix на demo-данных')

    vmax = max(max(row) for row in matrix) or 1
    for i, row in enumerate(matrix):
        for j, val in enumerate(row):
            color = 'white' if val > vmax * 0.5 else 'black'
            ax.text(j, i, str(val), ha='center', va='center',
                    color=color, weight='bold')
    fig.colorbar(im, ax=ax, fraction=0.045)
    fig.tight_layout()
    return _save(fig, f'{prefix}_confusion.png')
