#!/usr/bin/env python3
"""
hxdns.py — DNS recon CLI · Auditoría de seguridad DNS
© 2026 @hoxtxnDev — MIT License

EN: Multi-threaded DNS enumeration tool for security audits.
     Subdomain brute-force, record resolution (A/AAAA/MX/NS/TXT/CNAME/SOA),
     zone transfer (AXFR), and reverse PTR lookup. Stdlib only.

ES: Herramienta de enumeración DNS multihilo para auditorías de seguridad.
     Fuerza bruta de subdominios, resolución de registros, transferencia de
     zona y búsqueda inversa PTR. Solo usa librería estándar.

Usage / Uso:
    hxdns -d example.com
    hxdns -d example.com -w wordlist.txt --threads 100 --output json
    hxdns -d example.com --resolvers 8.8.8.8,1.1.1.1 --reverse
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Optional

# ── Constants / Constantes ──────────────────────────────────────────────────

__version__ = "1.0.0"
__author__  = "@hoxtxnDev"

DEFAULT_THREADS   = 50
DEFAULT_TIMEOUT   = 2.0
DEFAULT_RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

# EN: DNS query type codes per RFC 1035
# ES: Códigos de tipo de consulta DNS según RFC 1035
QTYPE: dict[str, int] = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6,
    "MX": 15, "TXT": 16, "AAAA": 28, "AXFR": 252, "PTR": 12,
}

# EN: Reverse mapping: numeric qtype → name
# ES: Mapeo inverso: tipo numérico → nombre
_RTYPE_NAME = {v: k for k, v in QTYPE.items()}


# ── Data model / Modelo de datos ────────────────────────────────────────────

@dataclass
class DNSRecord:
    """EN: Single resolved DNS record. ES: Registro DNS resuelto individual."""
    hostname:    str
    record_type: str
    value:       str
    source:      str = "resolution"  # resolution | brute-force | axfr | reverse


@dataclass
class ScanResult:
    """EN: Aggregated scan results. ES: Resultados consolidados del escaneo."""
    target:       str
    records:      list[DNSRecord] = field(default_factory=list)
    subdomains:   list[str]       = field(default_factory=list)
    axfr_success: list[str]       = field(default_factory=list)
    errors:       list[str]       = field(default_factory=list)
    duration_s:   float           = 0.0

    @property
    def total_records(self) -> int:
        return len(self.records)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["total_records"] = self.total_records
        return d


# ── DNS wire protocol / Protocolo DNS en bruto ──────────────────────────────

class DNSWire:
    """
    EN: Minimal RFC 1035 DNS query builder and parser. No external deps.
    ES: Constructor y analizador DNS mínimo RFC 1035. Sin dependencias externas.

    Builds query packets and parses response sections for A, AAAA, NS, CNAME,
    MX, TXT, SOA, PTR records with pointer-compression support.
    """

    @staticmethod
    def build_query(name: str, qtype: int, txid: int = 0x1337) -> bytes:
        """EN: Encode a DNS query packet. ES: Codifica un paquete de consulta DNS."""
        header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        labels = b""
        for label in name.rstrip(".").split("."):
            encoded = label.encode()
            labels += struct.pack("B", len(encoded)) + encoded
        question = labels + b"\x00" + struct.pack(">HH", qtype, 1)
        return header + question

    @staticmethod
    def parse_name(data: bytes, offset: int) -> tuple[str, int]:
        """EN: Parse a DNS name with pointer compression. ES: Analiza nombre DNS con compresión."""
        labels: list[str] = []
        jumped = False
        origin = offset

        while offset < len(data):
            b = data[offset]
            if b == 0:
                offset += 1
                break
            if (b & 0xC0) == 0xC0:
                if offset + 1 >= len(data):
                    break
                ptr = ((b & 0x3F) << 8) | data[offset + 1]
                if not jumped:
                    origin = offset + 2
                jumped = True
                offset = ptr
            else:
                offset += 1
                labels.append(data[offset:offset + b].decode(errors="replace"))
                offset += b

        return ".".join(labels), origin if jumped else offset

    @staticmethod
    def parse_response(data: bytes) -> list[tuple[str, str]]:
        """
        EN: Parse DNS response → list of (type, rdata). ES: Analiza respuesta DNS.
        Returns records from the answer section only.
        """
        if len(data) < 12:
            return []
        ancount = struct.unpack(">H", data[6:8])[0]
        if ancount == 0:
            return []

        offset = 12
        for _ in range(struct.unpack(">H", data[4:6])[0]):
            _, offset = DNSWire.parse_name(data, offset)
            offset += 4

        results: list[tuple[str, str]] = []

        for _ in range(ancount):
            if offset + 12 > len(data):
                break
            _, offset = DNSWire.parse_name(data, offset)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlen]
            offset += rdlen

            name = _RTYPE_NAME.get(rtype, str(rtype))

            try:
                if rtype == 1 and rdlen == 4:
                    results.append(("A", socket.inet_ntoa(rdata)))
                elif rtype == 28 and rdlen == 16:
                    results.append(("AAAA", socket.inet_ntop(socket.AF_INET6, rdata)))
                elif rtype in (2, 5, 12):
                    n, _ = DNSWire.parse_name(data, offset - rdlen)
                    results.append((name, n))
                elif rtype == 15:
                    pref = struct.unpack(">H", rdata[:2])[0]
                    n, _ = DNSWire.parse_name(data, offset - rdlen + 2)
                    results.append(("MX", f"{pref} {n}"))
                elif rtype == 16:
                    parts: list[str] = []
                    pos = 0
                    while pos < len(rdata):
                        slen = rdata[pos]; pos += 1
                        parts.append(rdata[pos:pos + slen].decode(errors="replace"))
                        pos += slen
                    results.append(("TXT", " ".join(parts)))
                elif rtype == 6:
                    mname, off = DNSWire.parse_name(data, offset - rdlen)
                    rname, _   = DNSWire.parse_name(data, off)
                    results.append(("SOA", f"{mname} {rname}"))
                else:
                    results.append((name, rdata.hex()))
            except Exception:
                continue

        return results


# ── DNS Resolver / Resolvedor DNS ───────────────────────────────────────────

class Resolver:
    """EN: UDP/TCP DNS resolver with fallback. ES: Resolvedor DNS UDP/TCP con fallback."""

    def __init__(self, nameservers: list[str], timeout: float) -> None:
        self.nameservers = nameservers
        self.timeout     = timeout

    def query(self, name: str, qtype: str) -> list[tuple[str, str]]:
        """EN: UDP query, tries each NS once. ES: Consulta UDP, prueba cada NS una vez."""
        code = QTYPE[qtype]
        packet = DNSWire.build_query(name, code)
        for ns in self.nameservers:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(packet, (ns, 53))
                    resp, _ = sock.recvfrom(4096)
                return DNSWire.parse_response(resp)
            except (socket.timeout, OSError):
                continue
        return []

    def query_tcp(self, name: str, qtype: str, ns: str) -> list[tuple[str, str]]:
        """EN: TCP query (required for AXFR). ES: Consulta TCP (requerida para AXFR)."""
        code = QTYPE[qtype]
        payload = struct.pack(">H", len(DNSWire.build_query(name, code)) + 2)
        tcp = payload + DNSWire.build_query(name, code)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout * 3)
                sock.connect((ns, 53))
                sock.sendall(tcp)
                chunks: list[bytes] = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            resp = b"".join(chunks)
            return DNSWire.parse_response(resp[2:]) if len(resp) > 2 else []
        except (socket.timeout, OSError, ConnectionRefusedError):
            return []


# ── Core scanner / Escáner principal ────────────────────────────────────────

class DNSRecon:
    """
    EN: Full reconnaissance engine. ES: Motor completo de reconocimiento.

    Pipeline:
      1. Resolve base records for the target domain
      2. Attempt AXFR against discovered NS servers
      3. Brute-force subdomains via wordlist (ThreadPoolExecutor)
      4. Reverse PTR lookup on all discovered IPs
    """

    def __init__(
        self,
        domain:    str,
        wordlist:  Optional[str]  = None,
        resolvers: list[str]      = DEFAULT_RESOLVERS,
        threads:   int            = DEFAULT_THREADS,
        timeout:   float          = DEFAULT_TIMEOUT,
        verbose:   bool           = False,
        reverse:   bool           = False,
    ) -> None:
        self.domain   = domain.rstrip(".")
        self.wordlist = wordlist
        self.threads  = threads
        self.verbose  = verbose
        self.reverse  = reverse
        self._res     = Resolver(resolvers, timeout)
        self._result  = ScanResult(target=self.domain)

    def run(self) -> ScanResult:
        """EN: Execute full recon. ES: Ejecuta el reconocimiento completo."""
        t0 = time.perf_counter()

        self._resolve_base()
        ns_ips = self._collect_ns_ips()

        if ns_ips:
            self._try_axfr(ns_ips)
        if self.wordlist:
            self._brute()
        if self.reverse:
            self._reverse_all()

        self._result.duration_s = round(time.perf_counter() - t0, 2)
        return self._result

    # ── Private ────────────────────────────────────────────────────────────

    def _resolve_base(self) -> None:
        """EN: Resolve all standard record types. ES: Resuelve todos los registros base."""
        self._log(f"\n  [*] Resolving base records / Resolviendo registros base: {self.domain}")
        for rtype in RECORD_TYPES:
            records = self._res.query(self.domain, rtype)
            for _, rdata in records:
                self._result.records.append(DNSRecord(self.domain, rtype, rdata))
                self._log(f"    . {rtype:<5} {rdata}")

    def _collect_ns_ips(self) -> list[str]:
        """EN: Resolve NS names to IPs. ES: Resuelve nombres NS a direcciones IP."""
        ips: list[str] = []
        for rec in self._result.records:
            if rec.record_type == "NS":
                for _, ip in self._res.query(rec.value.rstrip("."), "A"):
                    ips.append(ip)
        return ips

    def _try_axfr(self, ns_ips: list[str]) -> None:
        """EN: Attempt zone transfer. ES: Intenta transferencia de zona."""
        self._log(f"\n  [*] AXFR zone transfer / Transferencia de zona: {len(ns_ips)} NS(s)")
        for ns_ip in ns_ips:
            records = self._res.query_tcp(self.domain, "AXFR", ns_ip)
            if records:
                self._result.axfr_success.append(ns_ip)
                self._log(f"    [!] SUCCESS from / Exito desde {ns_ip} ({len(records)} records)")
                for rtype, rdata in records:
                    self._result.records.append(DNSRecord(self.domain, rtype, rdata, "axfr"))
            else:
                self._log(f"    . {ns_ip} -> refused / rechazado")

    def _brute(self) -> None:
        """EN: Brute-force subdomains concurrently. ES: Fuerza bruta concurrente de subdominios."""
        try:
            with open(self.wordlist, encoding="utf-8", errors="ignore") as fh:
                words = [line.strip() for line in fh if line.strip()]
        except OSError as exc:
            self._result.errors.append(f"Wordlist: {exc}")
            return

        self._log(f"\n  [*] Brute-forcing / Forzando {len(words)} subdomains ({self.threads} threads) ...")

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for future in as_completed(
                {pool.submit(self._try_sub, w): w for w in words}
            ):
                try:
                    future.result()
                except Exception as exc:
                    self._result.errors.append(str(exc))

    def _try_sub(self, word: str) -> None:
        """EN: Resolve one subdomain candidate. ES: Resuelve un candidato a subdominio."""
        fqdn = f"{word}.{self.domain}"
        records = self._res.query(fqdn, "A") or self._res.query(fqdn, "AAAA")
        if records:
            self._result.subdomains.append(fqdn)
            for rtype, rdata in records:
                self._result.records.append(DNSRecord(fqdn, rtype, rdata, "brute-force"))
                self._log(f"    [+] {fqdn} -> {rdata}")

    def _reverse_all(self) -> None:
        """EN: PTR lookup on all discovered IPs. ES: Búsqueda PTR inversa en todas las IPs."""
        ips = {r.value for r in self._result.records if r.record_type in ("A", "AAAA")}
        self._log(f"\n  [*] Reverse PTR / PTR inverso: {len(ips)} IP(s)")

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for future in as_completed(
                {pool.submit(self._ptr, ip): ip for ip in ips}
            ):
                try:
                    future.result()
                except Exception:
                    pass

    def _ptr(self, ip: str) -> None:
        """EN: PTR lookup for single IP. ES: Consulta PTR para una IP."""
        try:
            if ":" in ip:
                expanded = socket.inet_pton(socket.AF_INET6, ip).hex()
                arpa = ".".join(reversed(expanded)) + ".ip6.arpa"
            else:
                arpa = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"

            for _, rdata in self._res.query(arpa, "PTR"):
                self._result.records.append(DNSRecord(ip, "PTR", rdata, "reverse"))
                self._log(f"    . {ip} -> {rdata}")
        except Exception:
            pass

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg, file=sys.stderr)


# ── CLI / Interfaz de línea de comandos ─────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """EN: Build argument parser. ES: Construye el analizador de argumentos."""
    p = argparse.ArgumentParser(
        prog="hxdns",
        description=(
            "DNS recon tool — subdomain enum, record resolution, AXFR, reverse PTR\n"
            "Herramienta de reconocimiento DNS — enumeracion, resolucion, AXFR, PTR inverso"
        ),
        epilog=(
            "Examples / Ejemplos:\n"
            "  hxdns -d example.com\n"
            "  hxdns -d example.com -w subdomains.txt --threads 100\n"
            "  hxdns -d example.com --resolvers 8.8.8.8,1.1.1.1 --output json\n"
            "  hxdns -d 192.168.1.1 --reverse\n"
            "\n(c) 2026 @hoxtxnDev"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-d", "--domain", required=True, metavar="DOMAIN",
                   help="EN: Target domain/IP. ES: Dominio o IP objetivo.")
    p.add_argument("-w", "--wordlist", metavar="FILE",
                   help="EN: Subdomain wordlist. ES: Diccionario de subdominios.")
    p.add_argument("--resolvers", default=",".join(DEFAULT_RESOLVERS), metavar="IPs",
                   help=f"EN: DNS resolvers. ES: Resolvedores DNS. Default: {','.join(DEFAULT_RESOLVERS)}")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS, metavar="N",
                   help=f"EN: Thread count. ES: Hilos concurrentes. Default: {DEFAULT_THREADS}.")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SEC",
                   help=f"EN: Query timeout. ES: Tiempo de espera. Default: {DEFAULT_TIMEOUT}s.")
    p.add_argument("--reverse", action="store_true",
                   help="EN: Reverse PTR lookup. ES: Búsqueda PTR inversa.")
    p.add_argument("--output", choices=["text", "json"], default="text",
                   help="EN: Output format. ES: Formato de salida. Default: text.")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="EN: Verbose stderr. ES: Salida detallada a stderr.")
    return p


def parse_resolvers(raw: str) -> list[str]:
    """EN: Parse and validate comma-separated resolvers. ES: Analiza y valida resolvedores."""
    resolvers: list[str] = []
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            socket.inet_aton(token)
            resolvers.append(token)
        except OSError:
            print(f" [!] Invalid resolver / Resolvedor inválido: {token}", file=sys.stderr)
    return resolvers or DEFAULT_RESOLVERS


# ── Output / Salida ─────────────────────────────────────────────────────────

_BANNER = r"""
+----------------------------------------------------+
|                    hxdns  v1.0.0                   |
|           DNS Reconnaissance - Seguridad DNS       |
|              (c) 2026 @hoxtxnDev - MIT             |
+----------------------------------------------------+
"""


def print_header(domain: str, wordlist: Optional[str], threads: int, timeout: float) -> None:
    print(_BANNER)
    print(f"  [*] Target / Objetivo  : {domain}")
    print(f"  [*] Wordlist           : {wordlist or '-'}")
    print(f"  [*] Threads / Hilos   : {threads}    Timeout: {timeout}s")
    print()


def print_report(r: ScanResult) -> None:
    """EN: Print text report grouped by record type. ES: Reporte por tipo de registro."""
    print(f"\n{'-' * 55}")
    print(f"  [+] Scan complete / Escaneo completado: {r.duration_s}s - {r.total_records} records")
    print()

    groups: dict[str, list[DNSRecord]] = {}
    for rec in r.records:
        groups.setdefault(rec.record_type, []).append(rec)

    order = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR"] + [
        t for t in groups if t not in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR")
    ]

    for rtype in order:
        records = groups.get(rtype)
        if not records:
            continue
        print(f"  > {rtype} ({len(records)})")
        for rec in records:
            tag = f"  [{rec.source}]" if rec.source != "resolution" else ""
            print(f"    {rec.hostname:<42} {rec.value}{tag}")
        print()

    if r.subdomains:
        print(f"  > Subdomains ({len(r.subdomains)}):")
        for sub in sorted(set(r.subdomains)):
            print(f"    * {sub}")
        print()

    if r.axfr_success:
        print(f"  > [!] AXFR vulnerable NS:")
        for ns in r.axfr_success:
            print(f"    ! {ns}")
        print()

    if r.errors:
        print(f"  > Errors ({len(r.errors)}):")
        for err in r.errors:
            print(f"    x {err}")
        print()


# ── Entry point / Punto de entrada ──────────────────────────────────────────

def main() -> None:
    args = build_parser().parse_args()

    if args.timeout <= 0:
        build_parser().error("--timeout must be positive / debe ser positivo")
    if args.threads < 1:
        build_parser().error("--threads must be at least 1 / mínimo 1")

    resolvers = parse_resolvers(args.resolvers)

    if args.output == "text":
        print_header(args.domain, args.wordlist, args.threads, args.timeout)

    scanner = DNSRecon(
        domain=args.domain, wordlist=args.wordlist, resolvers=resolvers,
        threads=args.threads, timeout=args.timeout,
        verbose=args.verbose, reverse=args.reverse,
    )

    try:
        result = scanner.run()
    except KeyboardInterrupt:
        print("\n [!] Interrupted / Interrumpido", file=sys.stderr)
        sys.exit(130)

    if args.output == "json":
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print_report(result)

    # Semantic exit codes / Códigos de salida semánticos
    if result.errors and not result.records:
        sys.exit(1)   # fatal
    elif not result.records:
        sys.exit(2)   # clean, no results
    else:
        sys.exit(0)   # findings


if __name__ == "__main__":
    main()
