#!/usr/bin/env python3
"""
portcheck.py - TCP port checker that separates open / closed / filtered.

Run it from a machine OUTSIDE the server you are testing (another VPS,
your laptop on a different network). Testing from the server itself
(localhost) tells you nothing about what the internet can reach.

Usage:
  python3 portcheck.py example.com
  python3 portcheck.py example.com -p 22,25,80,443,587
  python3 portcheck.py 203.0.113.10 -p 1-1024 --timeout 3 --retries 2
"""
import argparse
import errno
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor

DEFAULT_PORTS = "22,25,80,110,143,443,465,587,993,995"
NAMES = {22: "SSH", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP",
         443: "HTTPS", 465: "SMTPS", 587: "Submission", 993: "IMAPS",
         995: "POP3S"}
SMTP_PORTS = {25, 587}
TLS_PORTS = {465, 993, 995, 443}


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        sys.exit(f"Invalid port(s): {bad}")
    return sorted(ports)


def try_connect(ip, port, timeout):
    """One TCP attempt. Returns (state, detail, socket_or_None)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return "open", "TCP handshake completed", s
    except socket.timeout:
        s.close()
        return "filtered", "no response (firewall DROP or packet loss)", None
    except ConnectionRefusedError:
        s.close()
        return "closed", "connection refused (nothing listening, or RST)", None
    except OSError as e:
        s.close()
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return ("rejected",
                    "ICMP unreachable (firewall REJECT, or no route)", None)
        return "error", f"{e.strerror or e}", None


def probe(ip, port, timeout, retries):
    """Retry on timeouts so a single lost packet is not reported as filtered."""
    result = ("filtered", "no response", None)
    for _ in range(retries):
        result = try_connect(ip, port, timeout)
        if result[0] != "filtered":
            break
    state, detail, sock = result
    banner = ""
    if state == "open" and sock:
        banner = grab_banner(sock, ip, port, timeout)
        try:
            sock.close()
        except OSError:
            pass
    return port, state, detail, banner


def grab_banner(sock, host, port, timeout):
    """Confirm a real service answers, not just a firewall accepting the SYN."""
    try:
        sock.settimeout(timeout)
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(sock, server_hostname=host) as t:
                return f"TLS ok ({t.version()})"
        if port in SMTP_PORTS or port in (22, 110, 143):
            data = sock.recv(200).decode("utf-8", "replace").strip()
            return data.splitlines()[0][:70] if data else "connected, no banner"
        if port == 80:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(200).decode("utf-8", "replace").strip()
            return data.splitlines()[0][:70] if data else "connected, no reply"
    except (socket.timeout, OSError, ssl.SSLError) as e:
        return f"connected, but service did not respond ({e.__class__.__name__})"
    return ""


def main():
    ap = argparse.ArgumentParser(description="Accurate TCP port checker")
    ap.add_argument("host")
    ap.add_argument("-p", "--ports", default=DEFAULT_PORTS)
    ap.add_argument("-t", "--timeout", type=float, default=4.0)
    ap.add_argument("-r", "--retries", type=int, default=2)
    ap.add_argument("-w", "--workers", type=int, default=50)
    args = ap.parse_args()

    try:
        ips = sorted({r[4][0] for r in socket.getaddrinfo(
            args.host, None, socket.AF_INET, socket.SOCK_STREAM)})
    except socket.gaierror as e:
        sys.exit(f"DNS lookup failed for {args.host}: {e}")

    ports = parse_ports(args.ports)
    for ip in ips:
        print(f"\nTarget: {args.host} ({ip})")
        print(f"{'PORT':<7}{'SERVICE':<12}{'STATE':<10}DETAIL")
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            results = ex.map(
                lambda p: probe(ip, p, args.timeout, args.retries), ports)
            for port, state, detail, banner in results:
                if state == "closed" and len(ports) > 50:
                    continue  # keep big scans readable
                extra = f"{detail}" + (f" | {banner}" if banner else "")
                print(f"{port:<7}{NAMES.get(port, '-'):<12}{state:<10}{extra}")


if __name__ == "__main__":
    main()
