from __future__ import annotations
import argparse
import sys
from collections import Counter
from pathlib import Path

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

from .flow import extract_flows
from .features import compute_features
from .classifier import classify


COLORS = {
    'HTTPS':       '\033[92m',
    'WireGuard':   '\033[91m',
    'OpenVPN':     '\033[91m',
    'Shadowsocks': '\033[95m',
    'Unknown':     '\033[90m',
}
RESET = '\033[0m'
BOLD  = '\033[1m'


def read_pcap(path: Path):
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    out = []
    for pkt in rdpcap(str(path)):
        if IP not in pkt:
            continue
        ip = pkt[IP]
        if TCP in pkt:
            proto, sport, dport = 'TCP', pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto, sport, dport = 'UDP', pkt[UDP].sport, pkt[UDP].dport
        else:
            continue
        payload = bytes(pkt[Raw].load) if Raw in pkt else b''
        out.append((float(pkt.time), ip.src, sport, ip.dst, dport, proto, payload))
    return out


def capture_live(interface: str, count: int):
    from scapy.all import sniff, IP, TCP, UDP, Raw
    out = []

    def handler(pkt):
        if IP not in pkt:
            return
        ip = pkt[IP]
        if TCP in pkt:
            proto, sport, dport = 'TCP', pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto, sport, dport = 'UDP', pkt[UDP].sport, pkt[UDP].dport
        else:
            return
        payload = bytes(pkt[Raw].load) if Raw in pkt else b''
        out.append((float(pkt.time), ip.src, sport, ip.dst, dport, proto, payload))

    print(f'Захватываю {count} пакетов с интерфейса {interface}…')
    sniff(iface=interface, prn=handler, count=count, store=False)
    return out


def print_flow(idx: int, flow, feats: dict, label: str,
               conf: float, reasons: list, verbose: bool):
    color = COLORS.get(label, RESET)
    print(f'{BOLD}#{idx:3d}{RESET}  {color}[{label:11s}]{RESET}  '
          f'conf={conf:.2f}  '
          f'{flow.src_ip}:{flow.src_port}  <->  '
          f'{flow.dst_ip}:{flow.dst_port}  ({flow.proto})')

    print(f'      пакетов={feats["packet_count"]:<4}  '
          f'байт={feats["total_bytes"]:<8}  '
          f'длительность={feats["duration"]:.2f}s')

    print(f'      avg_size={feats["avg_size"]:>6.0f} ± {feats["std_size"]:>5.0f}  '
          f'CV={feats["cv_size"]:.2f}  '
          f'iat={feats["avg_iat"]*1000:>5.1f}ms  '
          f'entropy={feats["avg_entropy"]:.2f}  '
          f'fwd={feats["fwd_ratio"]:.0%}')

    if feats['sni']:
        print(f'      SNI: {feats["sni"]}')
    if feats['has_tls'] and not feats['sni']:
        print(f'      TLS handshake: да, SNI: нет')
    if feats['constant_size']:
        print(f'      [!] постоянные размеры пакетов')

    if verbose:
        for r in reasons:
            print(f'      · {r}')
    print()


def print_summary(results):
    counter = Counter(r[0] for r in results)
    total = len(results)
    print(f'{BOLD}=== Сводка ==={RESET}')
    print(f'Всего потоков: {total}')
    for label, n in counter.most_common():
        color = COLORS.get(label, RESET)
        bar = '#' * int(n / total * 30)
        print(f'  {color}{label:12s}{RESET} {n:3d}  '
              f'({n/total:.0%})  {bar}')
    print()


def main():
    parser = argparse.ArgumentParser(
        description='Детектор VPN-трафика на основе анализа метаданных пакетов',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('--demo', action='store_true',
                     help='Использовать синтетический трафик')
    src.add_argument('--pcap', type=Path,
                     help='Путь к PCAP-файлу')
    src.add_argument('--interface',
                     help='Имя интерфейса для живого захвата')
    parser.add_argument('--count', type=int, default=1000,
                        help='Сколько пакетов захватить (для --interface)')
    parser.add_argument('--scale', type=int, default=1,
                        help='Для --demo: сколько потоков на протокол (по умолчанию 1)')
    parser.add_argument('--top', type=int, default=20,
                        help='Сколько потоков показать (по умолчанию 20)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Показать все правила, сработавшие на потоке')
    parser.add_argument('--stats', action='store_true',
                        help='Расширенная статистика по потокам')
    parser.add_argument('--plot', action='store_true',
                        help='Сохранить графики (PNG) в vpn_detector/output/')
    args = parser.parse_args()

    if args.demo:
        from .demo import generate_all
        print(f'Режим: синтетический трафик (демонстрация), scale={args.scale}\n')
        packets = generate_all(scale=args.scale)
    elif args.pcap:
        if not args.pcap.exists():
            sys.exit(f'Файл не найден: {args.pcap}')
        print(f'Читаю PCAP: {args.pcap}\n')
        packets = read_pcap(args.pcap)
    else:
        try:
            packets = capture_live(args.interface, args.count)
        except Exception as e:
            sys.exit(f'Ошибка захвата: {e}\n'
                     'Подсказка: на Windows нужно установить Npcap '
                     '(https://npcap.com)')

    if not packets:
        sys.exit('Нет пакетов для анализа.')

    flows = extract_flows(packets)
    flows.sort(key=lambda f: f.packet_count, reverse=True)

    print(f'{BOLD}Захвачено{RESET} пакетов: {len(packets)}, '
          f'{BOLD}потоков{RESET}: {len(flows)}\n')

    results = []
    for i, flow in enumerate(flows[:args.top], start=1):
        feats = compute_features(flow)
        label, conf, reasons = classify(feats)
        results.append((label, conf, flow, feats))
        print_flow(i, flow, feats, label, conf, reasons, args.verbose)

    print_summary(results)

    if args.stats or args.plot:
        from .stats import print_extended_stats, plot_all, print_accuracy
        if args.stats:
            print_extended_stats(results)
            if not args.plot:
                print_accuracy(results)
        if args.plot:
            prefix = 'demo' if args.demo else (args.pcap.stem if args.pcap else 'live')
            plot_all(results, out_prefix=prefix)


if __name__ == '__main__':
    main()
