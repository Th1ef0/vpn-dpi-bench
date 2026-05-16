from __future__ import annotations
from statistics import mean

import matplotlib.pyplot as plt
import numpy as np

from ._common import shannon_entropy, section, save_fig, PROTOCOL_COLORS


HTTP_SAMPLE = (
    b'GET /index.html HTTP/1.1\r\n'
    b'Host: example.com\r\n'
    b'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
    b'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n'
    b'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n'
    b'Accept-Language: en-US,en;q=0.5\r\n'
    b'Accept-Encoding: gzip, deflate\r\n'
    b'Connection: keep-alive\r\n\r\n'
)

DNS_SAMPLE = (
    b'\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
    b'\x03www\x07example\x03com\x00\x00\x01\x00\x01'
)

TEXT_SAMPLE = (
    b'Lorem ipsum dolor sit amet, consectetur adipiscing elit. '
    b'Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.'
)


DOMAINS = [
    b'google.com', b'youtube.com', b'wikipedia.org', b'github.com',
    b'cloudflare.com', b'reddit.com', b'stackoverflow.com', b'mozilla.org',
]


def _http_variant(rng: np.random.Generator) -> bytes:
    host = DOMAINS[int(rng.integers(0, len(DOMAINS)))]
    path = b'/' + bytes(rng.choice(list(b'abcdefghijklmnopqrstuvwxyz/-'),
                                    size=int(rng.integers(5, 40))).tolist())
    return (
        b'GET ' + path + b' HTTP/1.1\r\nHost: ' + host + b'\r\n'
        b'User-Agent: Mozilla/5.0\r\nAccept: text/html,*/*\r\n'
        b'Accept-Language: en-US,en;q=0.5\r\n'
        b'Accept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n'
    )


def _dns_variant(rng: np.random.Generator) -> bytes:
    host = DOMAINS[int(rng.integers(0, len(DOMAINS)))]
    labels = b''
    for part in host.split(b'.'):
        labels += bytes([len(part)]) + part
    labels += b'\x00\x00\x01\x00\x01'
    txn_id = bytes(rng.integers(0, 256, size=2, dtype=np.uint8))
    return txn_id + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + labels


def _text_variant(rng: np.random.Generator, size: int) -> bytes:
    base = TEXT_SAMPLE + b' '
    out = (base * (size // len(base) + 2))[:size]
    pos = int(rng.integers(0, len(out)))
    return out[:pos] + bytes(rng.integers(0x20, 0x7f, size=8, dtype=np.uint8)) + out[pos + 8:]


def gen_samples(n_per_class: int = 30, size: int = 512) -> dict[str, list[bytes]]:
    rng = np.random.default_rng(42)
    samples: dict[str, list[bytes]] = {'Text': [], 'HTTP': [], 'DNS': [], 'Random': []}
    for _ in range(n_per_class):
        samples['Text'].append(_text_variant(rng, size))
        http = _http_variant(rng)
        samples['HTTP'].append((http * (size // len(http) + 1))[:size])
        dns = _dns_variant(rng)
        samples['DNS'].append((dns * (size // len(dns) + 1))[:size])
        samples['Random'].append(bytes(rng.integers(0, 256, size=size, dtype=np.uint8)))
    return samples


def main() -> None:
    section('Бенч 1: энтропия Шеннона')

    samples = gen_samples()
    stats: dict[str, list[float]] = {}
    for label, blobs in samples.items():
        stats[label] = [shannon_entropy(b) for b in blobs]

    print(f'\n{"Класс":<10} {"мин":>6} {"средн":>7} {"макс":>6}')
    print('-' * 35)
    for label, vals in stats.items():
        print(f'{label:<10} {min(vals):>6.2f} {mean(vals):>7.2f} {max(vals):>6.2f}')

    threshold = 7.5
    print(f'\nПорог DPI на «шифр»: H >= {threshold}')
    for label, vals in stats.items():
        flagged = sum(1 for v in vals if v >= threshold)
        print(f'  {label:<10} помечено как «шифр»: '
              f'{flagged:3d}/{len(vals)} ({flagged / len(vals):.0%})')

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))

    labels = list(stats.keys())
    data = [stats[l] for l in labels]
    colors = [PROTOCOL_COLORS.get(l, '#888') for l in labels]

    bp = ax1.boxplot(data, tick_labels=labels, patch_artist=True, widths=0.55)
    for patch, c in zip(bp['boxes'], colors):
        patch.set_facecolor(c)
        patch.set_alpha(0.7)
    ax1.axhline(threshold, color='red', ls='--', lw=1,
                label=f'порог DPI = {threshold}')
    ax1.set_ylabel('Энтропия Шеннона, бит/байт')
    ax1.set_title('Распределение энтропии по типам трафика')
    ax1.set_ylim(0, 8.2)
    ax1.legend(loc='lower right')
    ax1.grid(axis='y', alpha=0.3)

    means = [mean(stats[l]) for l in labels]
    bars = ax2.bar(labels, means, color=colors, alpha=0.8, edgecolor='black')
    ax2.axhline(threshold, color='red', ls='--', lw=1)
    ax2.set_ylabel('Средняя энтропия, бит/байт')
    ax2.set_title('Средняя энтропия (чем выше — тем «шифрованнее»)')
    ax2.set_ylim(0, 8.5)
    for bar, val in zip(bars, means):
        ax2.text(bar.get_x() + bar.get_width() / 2, val + 0.1,
                 f'{val:.2f}', ha='center', fontsize=10, weight='bold')
    ax2.grid(axis='y', alpha=0.3)

    fig.suptitle('Bench 1 — Энтропия как сигнал шифрования', fontsize=13)
    fig.tight_layout()
    save_fig(fig, 'bench1_entropy.png')
    plt.close(fig)


if __name__ == '__main__':
    main()
