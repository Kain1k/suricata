"""Write synthetic Ethernet/IPv4/TCP captures to disk for offline IDS tests."""

import argparse
import struct
from ipaddress import IPv4Address
from pathlib import Path

CLIENT = IPv4Address("192.0.2.10").packed
SERVER = IPv4Address("198.51.100.20").packed
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
SYN, ACK, PSH = 0x02, 0x10, 0x08


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_frame(ports, seq, ack, flags, payload=b"", reply=False):
    src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    src_mac, dst_mac = (SERVER_MAC, CLIENT_MAC) if reply else (CLIENT_MAC, SERVER_MAC)
    tcp = struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 8192, 0, 0)
    pseudo_header = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp) + len(payload))
    tcp_checksum = checksum(pseudo_header + tcp + payload)
    tcp = tcp[:16] + struct.pack("!H", tcp_checksum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload),
                     0, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (dst_mac + src_mac + b"\x08\x00" + ip + tcp + payload).ljust(60, b"\0")


def http_exchange(path, client_port):
    client_ports = (client_port, 8080)
    server_ports = (8080, client_port)
    request = f"GET {path} HTTP/1.1\r\nHost: lab.invalid\r\nConnection: close\r\n\r\n".encode("ascii")
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    yield tcp_frame(client_ports, 100, 0, SYN)
    yield tcp_frame(server_ports, 200, 101, SYN | ACK, reply=True)
    yield tcp_frame(client_ports, 101, 201, ACK)
    yield tcp_frame(client_ports, 101, 201, PSH | ACK, request)
    yield tcp_frame(server_ports, 201, 101 + len(request), PSH | ACK, response, reply=True)
    yield tcp_frame(client_ports, 101 + len(request), 201 + len(response), ACK)


def write_pcap(path, frames):
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            seconds, micros = divmod(index * 50_000, 1_000_000)
            out.write(struct.pack("<IIII", 1_800_000_000 + seconds, micros, len(frame), len(frame)))
            out.write(frame)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    output = parser.parse_args().output_dir
    output.mkdir(parents=True, exist_ok=True)
    cases = {
        "scan-control": [tcp_frame((41000, 8080), 100, 0, SYN)],
        "scan-simulated": (tcp_frame((41000 + i, 8100 + i), 100, 0, SYN) for i in range(5)),
        "login-control": http_exchange("/lab-login", 42000),
        "login-simulated": (frame for i in range(5) for frame in http_exchange("/lab-login", 42000 + i)),
        "sqli-control": http_exchange("/lab-search?q=books", 43000),
        "sqli-marker": http_exchange("/lab-search?q=LAB-SQLI-MARKER", 43000),
    }
    for name, frames in cases.items():
        write_pcap(output / f"{name}.pcap", frames)


if __name__ == "__main__":
    main()
