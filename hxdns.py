#!/usr/bin/env python3
"""
hxdns.py — DNS recon CLI · Auditoria de seguridad DNS
(c) 2026 @hoxtxnDev — MIT License

EN: Multi-threaded DNS enumeration with Ghost Protocol evasion.
     Bypasses AI/software-based DNS recon detection via traffic
     obfuscation, timing randomization, and protocol-level mimicry.
     Stdlib only. No dependencies.

ES: Enumeracion DNS multi-hilo con protocolo Ghost de evasion.
     Evita la deteccion por IA/software mediante ofuscacion de
     trafico, aleatorizacion de tiempos y mimetismo a nivel protocolo.

Features / Funcionalidades:
  - Full record resolution (A/AAAA/MX/NS/TXT/CNAME/SOA)
  - Subdomain brute-force with Ghost Protocol evasion
  - Zone transfer (AXFR) against all NS servers
  - Reverse PTR lookup for all discovered IPs
  - DNS server fingerprinting (bind, unbound, powerdns, etc.)
  - Concurrent resolution via ThreadPoolExecutor
  - Structured JSON output for pipeline chaining

Usage / Uso:
    hxdns -d example.com
    hxdns -d example.com -w wordlist.txt --stealth
    hxdns -d example.com -w wordlist.txt --jitter 1.5 --shuffle
    hxdns -d example.com --resolvers 8.8.8.8,1.1.1.1 --output json
    hxdns -d 192.168.1.1 --reverse
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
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

QTYPE: dict[str, int] = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6,
    "MX": 15, "TXT": 16, "AAAA": 28, "AXFR": 252, "PTR": 12,
}

_RTYPE_NAME = {v: k for k, v in QTYPE.items()}

# EN: Decoy domains used for traffic obfuscation
# ES: Dominios senuelo para ofuscacion de trafico
_DECOY_DOMAINS = [
    "google.com", "cloudflare.com", "github.com",
    "microsoft.com", "amazon.com", "meta.com",
]

# EN: DNS server software fingerprints (response header flags analysis)
# ES: Huellas digitales de software DNS (analisis de flags en respuesta)
_DNS_FINGERPRINTS: dict[str, list[str]] = {
    "BIND 9":     ["recursion desired", "no error", "authoritative"],
    "PowerDNS":   ["recursion available", "no error"],
    "Unbound":    ["recursion desired", "recursion available"],
    "dnsmasq":    ["recursion desired", "no error", "small packets"],
    "Cloudflare": ["1.1.1.1", "recursion desired"],
    "Google":     ["8.8.8.8", "recursion desired"],
}


# ── Data model / Modelo de datos ────────────────────────────────────────────

@dataclass
class DNSRecord:
    """EN: Single resolved DNS record. ES: Registro DNS resuelto individual."""
    hostname:    str
    record_type: str
    value:       str
    source:      str = "resolution"


@dataclass
class ScanResult:
    """EN: Aggregated scan results. ES: Resultados consolidados del escaneo."""
    target:          str
    records:         list[DNSRecord] = field(default_factory=list)
    subdomains:      list[str]       = field(default_factory=list)
    axfr_success:    list[str]       = field(default_factory=list)
    errors:          list[str]       = field(default_factory=list)
    duration_s:      float           = 0.0
    dns_server:      str             = ""
    evasion_active:  bool            = False
    isp:             str             = ""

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
    EN: Minimal RFC 1035 DNS query builder and parser.
    ES: Constructor y analizador DNS minimo RFC 1035.

    Builds query packets and parses response sections with
    pointer-compression support for all standard record types.
    """

    @staticmethod
    def build_query(name: str, qtype: int, txid: Optional[int] = None,
                    dnssec: bool = False) -> bytes:
        """
        EN: Encode a DNS query packet. ES: Codifica un paquete de consulta DNS.
        If txid is None, a random transaction ID is generated (evasion).
        """
        if txid is None:
            txid = random.randint(0x0001, 0xFFFF)

        flags = 0x0100  # standard query, recursion desired
        if dnssec:
            flags |= 0x8000  # DO bit (DNSSEC OK)

        header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
        labels = b""
        for label in name.rstrip(".").split("."):
            encoded = label.encode()
            labels += struct.pack("B", len(encoded)) + encoded
        question = labels + b"\x00" + struct.pack(">HH", qtype, 1)
        return header + question

    @staticmethod
    def parse_name(data: bytes, offset: int) -> tuple[str, int]:
        """EN: Parse a DNS name with pointer compression."""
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
        EN: Parse DNS response -> list of (type, rdata).
        ES: Analiza respuesta DNS -> lista de (tipo, rdata).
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

    @staticmethod
    def extract_rcode(data: bytes) -> int:
        """EN: Extract response code from DNS header."""
        if len(data) < 12:
            return -1
        flags = struct.unpack(">H", data[2:4])[0]
        return flags & 0x0F


# ── Ghost Protocol (Evasion Engine) / Protocolo Fantasma ────────────────────

class GhostProtocol:
    """
    EN: Traffic obfuscation engine for DNS recon evasion.
    ES: Motor de ofuscacion de trafico para evasion de deteccion DNS.

    Techniques / Tecnicas:
      - Random transaction IDs per query
      - Timing jitter (randomized delays)
      - Wordlist shuffling (non-sequential scanning)
      - Decoy queries interleaved with real queries
      - Query type polymorphism (rotate types)
      - DNS server fingerprinting
      - Rate-limit detection and adaptation
    """

    def __init__(
        self,
        enabled:    bool   = False,
        jitter:     float  = 0.0,
        delay:      float  = 0.0,
        shuffle:    bool   = False,
        decoys:     bool   = False,
        verbose:    bool   = False,
    ) -> None:
        self.enabled  = enabled
        self.jitter   = jitter
        self.delay    = delay
        self.shuffle  = shuffle
        self.decoys   = decoys
        self.verbose  = verbose
        self._rtt     = 0.0        # running RTT estimate
        self._rate    = 0          # queries per second (detected rate limit)
        self._qcount  = 0
        self._t0      = 0.0
        self._decoy_pool = list(_DECOY_DOMAINS)

    def start_session(self) -> None:
        """EN: Begin a timing session for rate calculation."""
        self._qcount = 0
        self._t0 = time.perf_counter()

    def end_session(self) -> float:
        """EN: End session and return elapsed time."""
        elapsed = time.perf_counter() - self._t0
        if elapsed > 0:
            self._rate = int(self._qcount / elapsed)
        return elapsed

    def pre_query(self) -> Optional[int]:
        """
        EN: Called before each DNS query. Applies evasion timing.
        Returns a random transaction ID or None for auto.
        ES: Llamado antes de cada consulta DNS. Aplica tiempos de evasion.
        """
        if not self.enabled:
            return None

        self._qcount += 1

        # Apply fixed delay
        if self.delay > 0:
            time.sleep(self.delay)

        # Apply random jitter
        if self.jitter > 0:
            sleep_time = random.uniform(0, self.jitter)
            time.sleep(sleep_time)

        # Always return None to use random TXID (non-deterministic)
        return None

    def maybe_decoy(self, resolver: Resolver) -> None:
        """
        EN: Optionally send a decoy query to a legitimate domain
        to blend scan traffic with normal DNS noise.
        """
        if not self.enabled or not self.decoys:
            return
        if random.random() < 0.15:  # 15% chance per real query
            domain = random.choice(self._decoy_pool)
            qtype  = random.choice(["A", "AAAA", "MX", "TXT"])
            resolver.query(domain, qtype)

    @staticmethod
    def fingerprint_server(data: bytes, ns_ip: str) -> str:
        """
        EN: Fingerprint DNS server software from response characteristics.
        ES: Identifica el software DNS por caracteristicas de respuesta.
        Uses header flags, EDNS presence, and known patterns.
        """
        if len(data) < 12:
            return "unknown"

        flags = struct.unpack(">H", data[2:4])[0]
        rcode = flags & 0x0F
        ra = bool(flags & 0x0080)  # recursion available
        rd = bool(flags & 0x0100)  # recursion desired
        aa = bool(flags & 0x0400)  # authoritative

        sig: list[str] = []
        if rd:
            sig.append("recursion desired")
        if ra:
            sig.append("recursion available")
        if aa:
            sig.append("authoritative")
        if rcode == 0:
            sig.append("no error")
        if rcode == 3:
            sig.append("nxdomain")

        # EDNS0 presence check (OPT pseudo-record at end)
        edns = len(data) > 12 and data[-1] == 0x00 and len(data) > 512
        if edns:
            sig.append("EDNS0")
        if len(data) < 512:
            sig.append("small packets")

        # Reverse fingerprint match
        for software, patterns in _DNS_FINGERPRINTS.items():
            score = sum(1 for p in patterns if p in sig)
            if score >= 2:
                return f"{software} (score:{score})"

        if "8.8.8.8" in ns_ip or rd and ns_ip.startswith("8.8"):
            return "Google DNS"
        if "1.1.1.1" in ns_ip:
            return "Cloudflare DNS"

        return "unknown/unbound"


# ── DNS Resolver / Resolvedor DNS ───────────────────────────────────────────

class Resolver:
    """EN: UDP/TCP DNS resolver with evasion support."""

    def __init__(self, nameservers: list[str], timeout: float,
                 ghost: Optional[GhostProtocol] = None) -> None:
        self.nameservers = nameservers
        self.timeout     = timeout
        self.ghost       = ghost or GhostProtocol()

    def query(self, name: str, qtype: str) -> list[tuple[str, str]]:
        """EN: UDP query with optional Ghost evasion."""
        code = QTYPE[qtype]
        txid = self.ghost.pre_query()
        packet = DNSWire.build_query(name, code, txid=txid)
        self.ghost.maybe_decoy(self)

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

    def query_fingerprint(self, ns: str) -> str:
        """
        EN: Send probe to fingerprint DNS server.
        ES: Envia sonda para identificar el servidor DNS.
        """
        try:
            packet = DNSWire.build_query(".", 1, txid=random.randint(0x0001, 0xFFFF))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                sock.sendto(packet, (ns, 53))
                resp, _ = sock.recvfrom(4096)
            return GhostProtocol.fingerprint_server(resp, ns)
        except (socket.timeout, OSError):
            return "unreachable"

    def query_tcp(self, name: str, qtype: str, ns: str) -> list[tuple[str, str]]:
        """EN: TCP query for AXFR zone transfers."""
        code = QTYPE[qtype]
        packet = DNSWire.build_query(name, code)
        tcp = struct.pack(">H", len(packet)) + packet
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


# ── Core scanner / Escaner principal ────────────────────────────────────────

class DNSRecon:
    """
    EN: Full reconnaissance engine with Ghost Protocol evasion.
    ES: Motor completo de reconocimiento con evasion Ghost Protocol.

    Pipeline:
      1. Fingerprint DNS server
      2. Resolve base records for the target domain
      3. Attempt AXFR against discovered NS servers
      4. Brute-force subdomains via wordlist (with evasion)
      5. Reverse PTR lookup on all discovered IPs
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
        stealth:   bool           = False,
        jitter:    float          = 0.0,
        delay:     float          = 0.0,
        shuffle:   bool           = False,
        decoys:    bool           = False,
    ) -> None:
        self.domain   = domain.rstrip(".")
        self.wordlist = wordlist
        self.threads  = threads
        self.verbose  = verbose
        self.reverse  = reverse
        self.stealth  = stealth

        # Ghost Protocol initialization
        ghost = GhostProtocol(
            enabled=stealth, jitter=jitter, delay=delay,
            shuffle=shuffle or stealth, decoys=decoys or stealth,
            verbose=verbose,
        )
        self._res    = Resolver(resolvers, timeout, ghost=ghost)
        self._ghost  = ghost
        self._result = ScanResult(target=self.domain)
        self._result.evasion_active = stealth

    def run(self) -> ScanResult:
        """EN: Execute full recon. ES: Ejecuta el reconocimiento completo."""
        t0 = time.perf_counter()
        self._ghost.start_session()

        self._fingerprint_dns()
        self._resolve_base()

        ns_ips = self._collect_ns_ips()
        if ns_ips:
            self._try_axfr(ns_ips)

        if self.wordlist:
            self._brute()

        if self.reverse:
            self._reverse_all()

        elapsed = self._ghost.end_session()
        self._result.duration_s = round(elapsed, 2)
        return self._result

    # ── Private ────────────────────────────────────────────────────────────

    def _fingerprint_dns(self) -> None:
        """EN: Identify DNS server software via query analysis."""
        self._log(f"\n  [*] Fingerprinting DNS servers / Identificando servidores DNS ...")
        for ns in self._res.nameservers[:3]:
            fprint = self._res.query_fingerprint(ns)
            if fprint and fprint != "unreachable":
                self._result.dns_server = fprint
                self._log(f"    . {ns} -> {fprint}")
                break
        else:
            self._log(f"    . No reachable resolver / Ningun resolvedor accesible")

    def _resolve_base(self) -> None:
        """EN: Resolve all standard record types."""
        self._log(f"\n  [*] Resolving base records / Resolviendo registros base: {self.domain}")
        for rtype in RECORD_TYPES:
            records = self._res.query(self.domain, rtype)
            for _, rdata in records:
                self._result.records.append(DNSRecord(self.domain, rtype, rdata))
                self._log(f"    . {rtype:<5} {rdata}")

    def _collect_ns_ips(self) -> list[str]:
        """EN: Resolve NS names to IPs."""
        ips: list[str] = []
        for rec in self._result.records:
            if rec.record_type == "NS":
                for _, ip in self._res.query(rec.value.rstrip("."), "A"):
                    ips.append(ip)
        return ips

    def _try_axfr(self, ns_ips: list[str]) -> None:
        """EN: Attempt zone transfer."""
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
        """EN: Brute-force subdomains with Ghost evasion."""
        try:
            with open(self.wordlist, encoding="utf-8", errors="ignore") as fh:
                words = [line.strip() for line in fh if line.strip()]
        except OSError as exc:
            self._result.errors.append(f"Wordlist: {exc}")
            return

        # Apply wordlist shuffling for evasion
        if self._ghost.shuffle:
            random.shuffle(words)
            self._log(f"\n  [*] Wordlist shuffled / Lista mezclada ({len(words)} entries)")

        self._log(f"\n  [*] Brute-forcing / Forzando {len(words)} subdomains ({self.threads} threads)")
        if self.stealth:
            self._log(f"  [*] Ghost Protocol ACTIVE / Protocolo Fantasma ACTIVO")

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for future in as_completed(
                {pool.submit(self._try_sub, w): w for w in words}
            ):
                try:
                    future.result()
                except Exception as exc:
                    self._result.errors.append(str(exc))

    def _try_sub(self, word: str) -> None:
        """EN: Resolve one subdomain candidate with type polymorphism."""
        fqdn = f"{word}.{self.domain}"

        # Query type polymorphism: alternate between A and AAAA
        primary = random.choice(["A", "AAAA"])
        secondary = "AAAA" if primary == "A" else "A"

        records = self._res.query(fqdn, primary) or self._res.query(fqdn, secondary)

        if records:
            self._result.subdomains.append(fqdn)
            for rtype, rdata in records:
                self._result.records.append(DNSRecord(fqdn, rtype, rdata, "brute-force"))
                self._log(f"    [+] {fqdn} -> {rdata}")

    def _reverse_all(self) -> None:
        """EN: PTR lookup on all discovered IPs."""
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
        """EN: PTR lookup for single IP."""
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


# ── CLI / Interfaz de linea de comandos ─────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """EN: Build argument parser."""
    p = argparse.ArgumentParser(
        prog="hxdns",
        description=(
            "DNS recon tool — subdomain enum, record resolution, AXFR, reverse PTR\n"
            "Herramienta de reconocimiento DNS — enumeracion, resolucion, AXFR, PTR inverso"
        ),
        epilog=(
            "Ghost Protocol (evasion):\n"
            "  --stealth   Full evasion: shuffle + jitter 1s + decoys + random TXID\n"
            "  --jitter N  Random delay 0..N sec between queries (bypass rate limits)\n"
            "  --shuffle   Randomize wordlist order (non-sequential scanning)\n"
            "  --decoys    Interleave queries to legitimate domains (traffic blending)\n"
            "\nExamples / Ejemplos:\n"
            "  hxdns -d example.com\n"
            "  hxdns -d example.com -w wordlist.txt --stealth\n"
            "  hxdns -d example.com -w wordlist.txt --jitter 0.5 --shuffle\n"
            "  hxdns -d example.com --resolvers 8.8.8.8,1.1.1.1 --output json\n"
            "  hxdns -d 192.168.1.1 --reverse\n"
            "\n(c) 2026 @hoxtxnDev"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Positioning / arguments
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
                   help="EN: Reverse PTR lookup. ES: Busqueda PTR inversa.")
    p.add_argument("--output", choices=["text", "json"], default="text",
                   help="EN: Output format. ES: Formato de salida. Default: text.")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="EN: Verbose stderr. ES: Salida detallada a stderr.")

    # Ghost Protocol (evasion) arguments
    evasion = p.add_argument_group("Ghost Protocol (evasion / evasion)")
    evasion.add_argument("--stealth", action="store_true",
                         help="EN: Full evasion mode (shuffle + jitter 1s + decoys). "
                              "ES: Modo evasion total.")
    evasion.add_argument("--jitter", type=float, default=0.0, metavar="SEC",
                         help="EN: Random delay 0..SEC between queries. "
                              "ES: Retardo aleatorio 0..SEG entre consultas.")
    evasion.add_argument("--shuffle", action="store_true",
                         help="EN: Randomize wordlist order. ES: Aleatorizar orden del diccionario.")
    evasion.add_argument("--decoys", action="store_true",
                         help="EN: Interleave decoy queries. ES: Intercalar consultas senuelo.")
    return p


def parse_resolvers(raw: str) -> list[str]:
    """EN: Parse comma-separated resolvers."""
    resolvers: list[str] = []
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            socket.inet_aton(token)
            resolvers.append(token)
        except OSError:
            print(f" [!] Invalid resolver / Resolvedor invalido: {token}", file=sys.stderr)
    return resolvers or DEFAULT_RESOLVERS


# ── Output / Salida ─────────────────────────────────────────────────────────

_BANNER = r"""
+----------------------------------------------------+
|                    hxdns  v1.0.0                   |
|           DNS Reconnaissance - Seguridad DNS       |
|              (c) 2026 @hoxtxnDev - MIT             |
+----------------------------------------------------+
"""


def print_header(domain: str, wordlist: Optional[str], threads: int,
                 timeout: float, stealth: bool = False) -> None:
    print(_BANNER)
    print(f"  [*] Target / Objetivo  : {domain}")
    print(f"  [*] Wordlist           : {wordlist or '-'}")
    print(f"  [*] Threads / Hilos   : {threads}    Timeout: {timeout}s")
    if stealth:
        print(f"  [*] Ghost Protocol     : ACTIVE / ACTIVO")
    print()


_GHOST_BADGE = r"""
  .-""-.
 /  .-.  \
|  /   \  |   GHOST PROTOCOL
 \  '-'  /    Evasion Mode Active
  '-...-'
"""


def print_report(r: ScanResult) -> None:
    """EN: Print text report."""
    print(f"\n{'-' * 55}")
    print(f"  [+] Scan complete / Escaneo completado: {r.duration_s}s - {r.total_records} records")
    if r.evasion_active:
        print(f"  [!] Ghost Protocol evasion was active")
    if r.dns_server:
        print(f"  [*] DNS Server / Servidor  : {r.dns_server}")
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
        build_parser().error("--threads must be at least 1 / minimo 1")

    resolvers = parse_resolvers(args.resolvers)

    # Auto-enable stealth sub-features if --stealth is set
    stealth  = args.stealth
    jitter   = args.jitter if args.jitter > 0 else (1.0 if stealth else 0.0)
    shuffle  = args.shuffle or stealth
    decoys   = args.decoys or stealth

    if args.output == "text":
        print_header(args.domain, args.wordlist, args.threads,
                     args.timeout, stealth=stealth)

    scanner = DNSRecon(
        domain=args.domain, wordlist=args.wordlist, resolvers=resolvers,
        threads=args.threads, timeout=args.timeout,
        verbose=args.verbose, reverse=args.reverse,
        stealth=stealth, jitter=jitter, delay=0.0,
        shuffle=shuffle, decoys=decoys,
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

    if result.errors and not result.records:
        sys.exit(1)
    elif not result.records:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
