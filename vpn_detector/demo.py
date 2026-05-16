from __future__ import annotations
import os
import random


def make_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode('ascii')

    sn_entry = bytes([0x00]) + len(sni_bytes).to_bytes(2, 'big') + sni_bytes
    sn_list = len(sn_entry).to_bytes(2, 'big') + sn_entry

    sni_ext = bytes([0x00, 0x00]) + len(sn_list).to_bytes(2, 'big') + sn_list

    ec_points  = bytes([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00])
    sig_algs   = bytes([0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07])
    extensions = sni_ext + ec_points + sig_algs

    body = (
        bytes([0x03, 0x03])
        + os.urandom(32)
        + bytes([0x00])
        + bytes([0x00, 0x08])
        + bytes([0x13, 0x01, 0x13, 0x02,
                 0x13, 0x03, 0xc0, 0x2f])
        + bytes([0x01, 0x00])
        + len(extensions).to_bytes(2, 'big')
        + extensions
    )

    handshake = bytes([0x01]) + len(body).to_bytes(3, 'big') + body
    record = bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, 'big') + handshake
    return record


def gen_https_flow(t0: float, client: str, server: str, dport: int = 443):
    pkts = []
    sport = random.randint(40000, 60000)

    pkts.append((t0, client, sport, server, dport, 'TCP',
                 make_tls_client_hello('www.google.com')))

    for i in range(3):
        size = random.randint(1200, 1500)
        pkts.append((t0 + 0.05 + i * 0.01, server, dport, client, sport,
                     'TCP', os.urandom(size)))

    t = t0 + 0.5
    for _ in range(40):
        if random.random() < 0.8:
            size = random.randint(800, 1500)
            pkts.append((t, server, dport, client, sport, 'TCP', os.urandom(size)))
        else:
            size = random.randint(80, 300)
            pkts.append((t, client, sport, server, dport, 'TCP', os.urandom(size)))
        t += random.uniform(0.005, 0.05)

    return pkts


def gen_wireguard_flow(t0: float, client: str, server: str):
    pkts = []
    sport = random.randint(40000, 60000)
    dport = 51820

    pkts.append((t0, client, sport, server, dport, 'UDP',
                 bytes([0x01, 0x00, 0x00, 0x00]) + os.urandom(144)))

    pkts.append((t0 + 0.05, server, dport, client, sport, 'UDP',
                 bytes([0x02, 0x00, 0x00, 0x00]) + os.urandom(88)))

    t = t0 + 0.1
    for _ in range(60):
        size = random.choice([1400, 1404, 1408])
        direction_fwd = random.random() < 0.5
        if direction_fwd:
            pkts.append((t, client, sport, server, dport, 'UDP',
                         bytes([0x04, 0x00, 0x00, 0x00]) + os.urandom(size - 4)))
        else:
            pkts.append((t, server, dport, client, sport, 'UDP',
                         bytes([0x04, 0x00, 0x00, 0x00]) + os.urandom(size - 4)))
        t += random.uniform(0.005, 0.02)

    return pkts


def gen_openvpn_flow(t0: float, client: str, server: str):
    pkts = []
    sport = random.randint(40000, 60000)
    dport = 1194

    pkts.append((t0, client, sport, server, dport, 'TCP',
                 bytes([0x00, 0x2E, 0x38, 0x01]) + os.urandom(40)))

    fake_tls = (
        bytes([0x16, 0x03, 0x03, 0x00, 0x50])
        + bytes([0x01, 0x00, 0x00, 0x4c])
        + bytes([0x03, 0x03])
        + os.urandom(32)
        + bytes([0x00])
        + bytes([0x00, 0x04, 0x00, 0x35, 0x00, 0x2f])
        + bytes([0x01, 0x00])
        + bytes([0x00, 0x10])
        + os.urandom(16)
    )
    pkts.append((t0 + 0.02, client, sport, server, dport, 'TCP', fake_tls))

    t = t0 + 0.1
    for _ in range(50):
        size = random.randint(200, 1400)
        if random.random() < 0.5:
            pkts.append((t, client, sport, server, dport, 'TCP', os.urandom(size)))
        else:
            pkts.append((t, server, dport, client, sport, 'TCP', os.urandom(size)))
        t += random.uniform(0.01, 0.04)

    return pkts


def gen_shadowsocks_flow(t0: float, client: str, server: str):
    pkts = []
    sport = random.randint(40000, 60000)
    dport = random.choice([8388, 9999, 12345])

    salt = os.urandom(32)
    pkts.append((t0, client, sport, server, dport, 'TCP', salt + os.urandom(100)))

    t = t0 + 0.05
    for _ in range(50):
        size = random.randint(500, 1400)
        if random.random() < 0.5:
            pkts.append((t, client, sport, server, dport, 'TCP', os.urandom(size)))
        else:
            pkts.append((t, server, dport, client, sport, 'TCP', os.urandom(size)))
        t += random.uniform(0.01, 0.05)

    return pkts


_HTTPS_SERVERS = [
    '142.250.74.46', '142.250.180.78', '151.101.1.69',
    '104.16.132.229', '162.159.135.232',
]
_WG_SERVERS = ['185.222.111.10', '193.32.127.71', '95.179.131.22']
_OVPN_SERVERS = ['23.94.55.20', '45.76.92.130', '198.252.107.5']
_SS_SERVERS  = ['203.104.211.5', '156.232.10.99', '79.137.40.55']


def generate_all(scale: int = 1):
    random.seed(42)
    t = 1700000000.0
    packets = []
    for i in range(scale):
        client = f'192.168.1.{10 + i % 50}'
        packets += gen_https_flow(t + i * 20,
                                  client, _HTTPS_SERVERS[i % len(_HTTPS_SERVERS)])
        packets += gen_wireguard_flow(t + 5 + i * 20,
                                      client, _WG_SERVERS[i % len(_WG_SERVERS)])
        packets += gen_openvpn_flow(t + 10 + i * 20,
                                    client, _OVPN_SERVERS[i % len(_OVPN_SERVERS)])
        packets += gen_shadowsocks_flow(t + 15 + i * 20,
                                        client, _SS_SERVERS[i % len(_SS_SERVERS)])
    packets.sort(key=lambda p: p[0])
    return packets
