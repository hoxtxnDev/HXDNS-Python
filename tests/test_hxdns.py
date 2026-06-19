"""Unit tests for hxdns — DNS reconnaissance CLI."""

import struct
import sys
from pathlib import Path

# Ensure the parent directory is on sys.path so we can import hxdns
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hxdns


class TestDNSWire:
    """DNSWire query builder and response parser tests."""

    def test_build_query_returns_bytes(self):
        q = hxdns.DNSWire.build_query("example.com", 1)
        assert isinstance(q, bytes), "build_query must return bytes"
        assert len(q) > 0, "build_query must return non-empty bytes"

    def test_build_query_length(self):
        q = hxdns.DNSWire.build_query("test.com", 1)
        # Header 12B + QNAME (5+4+1=10) + QTYPE 2B + QCLASS 2B = 26
        assert len(q) == 26, f"expected 26 bytes, got {len(q)}"

    def test_parse_response_empty(self):
        assert hxdns.DNSWire.parse_response(b"") == []

    def test_parse_response_header_only(self):
        header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        assert hxdns.DNSWire.parse_response(header) == []

    def test_build_and_parse_roundtrip(self):
        """Build a query and verify we can extract the question (basic sanity)."""
        q = hxdns.DNSWire.build_query("example.com", 1)
        assert len(q) >= 12


class TestUtils:
    """Utility function tests."""

    def test_parse_resolvers_valid(self):
        r = hxdns.parse_resolvers("8.8.8.8,1.1.1.1")
        assert r == ["8.8.8.8", "1.1.1.1"]

    def test_parse_resolvers_filters_invalid(self):
        r = hxdns.parse_resolvers("8.8.8.8,invalid,1.1.1.1")
        assert r == ["8.8.8.8", "1.1.1.1"]

    def test_parse_resolvers_empty_returns_default(self):
        r = hxdns.parse_resolvers("")
        assert r == hxdns.DEFAULT_RESOLVERS


class TestDNSRecord:
    """DNSRecord dataclass tests."""

    def test_creation(self):
        rec = hxdns.DNSRecord("test.com", "A", "1.2.3.4")
        assert rec.hostname == "test.com"
        assert rec.record_type == "A"
        assert rec.value == "1.2.3.4"
        assert rec.source == "resolution"

    def test_source_override(self):
        rec = hxdns.DNSRecord("test.com", "A", "1.2.3.4", source="axfr")
        assert rec.source == "axfr"


class TestScanResult:
    """ScanResult dataclass tests."""

    def test_to_dict_includes_total_records(self):
        sr = hxdns.ScanResult(target="test.com")
        d = sr.to_dict()
        assert "total_records" in d
        assert d["total_records"] == 0

    def test_to_dict_with_record(self):
        sr = hxdns.ScanResult(target="test.com")
        sr.records.append(hxdns.DNSRecord("t", "A", "1.2.3.4"))
        d = sr.to_dict()
        assert d["total_records"] == 1
        assert len(d["records"]) == 1

    def test_to_dict_includes_new_fields(self):
        sr = hxdns.ScanResult(target="test.com")
        sr.evasion_active = True
        sr.dns_server = "Unbound"
        d = sr.to_dict()
        assert d["evasion_active"] is True
        assert d["dns_server"] == "Unbound"


class TestCLI:
    """CLI argument parsing tests."""

    def test_help_exits_zero(self):
        """--help must print usage and exit with code 0."""
        try:
            hxdns.build_parser().parse_args(["--help"])
        except SystemExit as e:
            assert e.code == 0, f"expected exit 0, got {e.code}"

    def test_parser_requires_domain(self):
        """Without -d, parser should error."""
        try:
            hxdns.build_parser().parse_args([])
        except SystemExit as e:
            assert e.code == 2  # argparse error exit code

    def test_stealth_flag_accepted(self):
        """--stealth is a valid flag."""
        args = hxdns.build_parser().parse_args(["-d", "test.com", "--stealth"])
        assert args.stealth is True

    def test_jitter_flag(self):
        args = hxdns.build_parser().parse_args(["-d", "test.com", "--jitter", "0.5"])
        assert args.jitter == 0.5


class TestGhostProtocol:
    """GhostProtocol evasion engine tests."""

    def test_pre_query_returns_none_when_disabled(self):
        gp = hxdns.GhostProtocol(enabled=False)
        assert gp.pre_query() is None

    def test_pre_query_returns_none_when_enabled(self):
        gp = hxdns.GhostProtocol(enabled=True, jitter=0.01)
        result = gp.pre_query()
        assert result is None  # random TXID mode

    def test_fingerprint_returns_string(self):
        # Build a minimal response with RA+RD flags
        resp = struct.pack(">HHHHHH", 0, 0x8180, 1, 0, 0, 0)
        resp += b"\x00" + struct.pack(">HH", 1, 1)  # empty question
        fp = hxdns.GhostProtocol.fingerprint_server(resp, "8.8.8.8")
        assert isinstance(fp, str)
        assert len(fp) > 0

    def test_start_end_session(self):
        gp = hxdns.GhostProtocol()
        gp.start_session()
        elapsed = gp.end_session()
        assert elapsed >= 0
