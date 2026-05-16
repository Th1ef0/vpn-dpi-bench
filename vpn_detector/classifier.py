from __future__ import annotations
from typing import Tuple, List


VPN_PORTS = {
    1194:  'OpenVPN',
    1701:  'L2TP',
    500:   'IKEv2',
    4500:  'IKEv2/NAT-T',
    51820: 'WireGuard',
}


def classify(features: dict) -> Tuple[str, float, List[str]]:
    reasons: List[str] = []
    scores = {
        'HTTPS':       0.0,
        'WireGuard':   0.0,
        'OpenVPN':     0.0,
        'Shadowsocks': 0.0,
    }

    proto = features['proto']
    dport = features['dst_port']
    sport = features['src_port']

    if features['has_tls']:
        scores['HTTPS'] += 0.4
        reasons.append('Обнаружен TLS-handshake (+0.4 HTTPS)')
        if features['sni']:
            scores['HTTPS'] += 0.3
            reasons.append(f"Найден SNI={features['sni']!r} (+0.3 HTTPS)")
        else:
            scores['OpenVPN'] += 0.25
            reasons.append('TLS без SNI — подозрительно (+0.25 OpenVPN)')

    e = features['avg_entropy']
    if e > 7.5 and not features['has_tls']:
        scores['Shadowsocks'] += 0.5
        reasons.append(f'Высокая энтропия {e:.2f} без TLS (+0.5 Shadowsocks)')
    elif e > 7.0 and not features['has_tls']:
        scores['Shadowsocks'] += 0.25
        reasons.append(f'Повышенная энтропия {e:.2f} без TLS (+0.25 Shadowsocks)')
    elif e > 7.5:
        scores['WireGuard'] += 0.05
        reasons.append(f'Энтропия {e:.2f} — данные зашифрованы')

    if proto == 'UDP':
        scores['WireGuard'] += 0.2
        reasons.append('UDP-транспорт (+0.2 WireGuard)')
        if features['constant_size']:
            scores['WireGuard'] += 0.4
            reasons.append(
                f"Постоянный размер пакетов "
                f"(CV={features['cv_size']:.2f}) (+0.4 WireGuard)"
            )

    for port in (sport, dport):
        if port in VPN_PORTS:
            vpn_name = VPN_PORTS[port]
            label = vpn_name if vpn_name in scores else 'OpenVPN'
            scores[label] = scores.get(label, 0) + 0.5
            reasons.append(f'Порт {port} = {vpn_name} (+0.5)')
            break

    if proto == 'TCP' and (dport == 443 or sport == 443) and features['has_tls']:
        scores['HTTPS'] += 0.15
        reasons.append('Порт 443 + TLS (+0.15 HTTPS)')

    if proto == 'UDP' and 140 <= features['avg_size'] <= 200:
        if features['packet_count'] >= 2:
            scores['WireGuard'] += 0.2
            reasons.append('Размер пакетов ~148 байт (handshake WireGuard) (+0.2)')

    fwd = features['fwd_ratio']
    if 0.4 <= fwd <= 0.6 and features['packet_count'] > 10:
        scores['WireGuard']   += 0.1
        scores['Shadowsocks'] += 0.1
        reasons.append(f'Симметричный трафик ({fwd:.0%} fwd) (+0.1)')
    elif fwd < 0.3 or fwd > 0.7:
        scores['HTTPS'] += 0.1
        reasons.append(f'Асимметрия ({fwd:.0%} fwd) — типично для HTTP (+0.1)')

    label, score = max(scores.items(), key=lambda kv: kv[1])
    if score < 0.35:
        return 'Unknown', score, reasons
    return label, min(score, 1.0), reasons
