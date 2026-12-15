"""Laboratoriya xizmatlari: berilgan TCP/UDP portlarda oddiy tinglovchilar ochadi.
Foydalanish: python3 listeners.py tcp:22,23,8080 udp:161
"""
import socket
import sys
import threading


def parse_args(args):
    listeners = []
    for arg in args:
        try:
            proto, raw_ports = arg.split(":", 1)
        except ValueError as exc:
            raise ValueError(f"Noto'g'ri argument: {arg!r}; tcp:80 yoki udp:53 ko'rinishida bering") from exc
        if proto not in {"tcp", "udp"}:
            raise ValueError(f"Protokol tcp yoki udp bo'lishi kerak: {proto!r}")
        for raw_port in raw_ports.split(","):
            try:
                port = int(raw_port)
            except ValueError as exc:
                raise ValueError(f"Port butun son bo'lishi kerak: {raw_port!r}") from exc
            if not 1 <= port <= 65535:
                raise ValueError(f"Port 1–65535 oralig'ida bo'lishi kerak: {port}")
            listeners.append((proto, port))
    if not listeners:
        raise ValueError("Kamida bitta tinglovchi tcp:PORT yoki udp:PORT ko'rinishida kerak")
    return listeners


def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        try:
            conn.sendall(b"lab-service\r\n")
        finally:
            conn.close()


def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        _, addr = s.recvfrom(2048)
        s.sendto(b"lab-udp\n", addr)


def main():
    threads = []
    try:
        listeners = parse_args(sys.argv[1:])
    except ValueError as exc:
        print(f"Xato: {exc}", file=sys.stderr)
        return 2
    for proto, port in listeners:
        fn = tcp_server if proto == "tcp" else udp_server
        t = threading.Thread(target=fn, args=(port,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
