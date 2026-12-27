"""Self-contained unit tests for my-net-audit.

No root, no real network, no Scapy required: sr1 and packet classes are mocked
with lightweight fakes so these tests run everywhere (including CI).
"""

import json
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, "..")
import scanner


class FakePacket:
    """Base for fake Scapy layers; supports '/' chaining."""
    def __init__(self, **fields):
        self.fields = fields

    def __truediv__(self, other):
        return self

    def __rtruediv__(self, other):
        return self


class FakeIP(FakePacket):
    pass


class FakeTCP(FakePacket):
    pass


class FakeUDP(FakePacket):
    pass


class FakeICMP(FakePacket):
    pass


class FakeReply:
    """Stand-in for a Scapy reply: indexed by layer class name."""
    def __init__(self, **layers):
        self._layers = layers  # key: layer class name -> dict of fields

    def haslayer(self, cls):
        return cls.__name__ in self._layers

    def __getitem__(self, cls):
        return types.SimpleNamespace(**self._layers[cls.__name__])


def patch_scapy(sr1_return=None, sr1_side_effect=None):
    """Return a list of patches replacing scanner's Scapy symbols with fakes."""
    kwargs = {"return_value": sr1_return}
    if sr1_side_effect is not None:
        kwargs = {"side_effect": sr1_side_effect}
    return [
        mock.patch.object(scanner, "IP", FakeIP),
        mock.patch.object(scanner, "TCP", FakeTCP),
        mock.patch.object(scanner, "UDP", FakeUDP),
        mock.patch.object(scanner, "ICMP", FakeICMP),
        mock.patch.object(scanner, "sr1", **kwargs),
    ]


def with_scapy(sr1_return=None, sr1_side_effect=None):
    """Context manager that applies all Scapy fakes at once."""
    class _Bundle:
        def __enter__(self):
            self.patches = patch_scapy(sr1_return, sr1_side_effect)
            for p in self.patches:
                p.start()
            return self

        def __exit__(self, *exc):
            for p in reversed(self.patches):
                p.stop()
            return False
    return _Bundle()


class TestParseArgs(unittest.TestCase):
    def test_defaults(self):
        a = scanner.parse_args(["192.168.1.10"])
        self.assertEqual(a.target, "192.168.1.10")
        self.assertEqual(a.mode, "tcp")
        self.assertEqual(a.ports, "22,80,443")
        self.assertEqual(a.timeout, 1.0)
        self.assertEqual(a.workers, 50)
        self.assertEqual(a.output, "text")

    def test_all_modes(self):
        for mode in ("tcp", "udp", "icmp", "os"):
            a = scanner.parse_args(["1.2.3.4", "-m", mode])
            self.assertEqual(a.mode, mode)

    def test_invalid_mode_exits(self):
        with self.assertRaises(SystemExit):
            scanner.parse_args(["1.2.3.4", "-m", "arp"])


class TestParseTargets(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(scanner.parse_targets("192.168.1.10"), ["192.168.1.10"])

    def test_small_cidr_excludes_network_and_broadcast(self):
        self.assertEqual(scanner.parse_targets("192.168.1.0/30"),
                         ["192.168.1.1", "192.168.1.2"])

    def test_cidr_count(self):
        self.assertEqual(len(scanner.parse_targets("192.168.1.0/24")), 254)

    def test_invalid_target(self):
        with self.assertRaises(ValueError):
            scanner.parse_targets("not-an-ip")

    def test_ipv6_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_targets("2001:db8::1")

    def test_too_large_cidr(self):
        with self.assertRaises(ValueError):
            scanner.parse_targets("10.0.0.0/8")


class TestParsePorts(unittest.TestCase):
    def test_single_and_list(self):
        self.assertEqual(scanner.parse_ports("443,22,80"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(scanner.parse_ports("80-83"), [80, 81, 82, 83])

    def test_mixed_dedup_sorted(self):
        self.assertEqual(scanner.parse_ports("80,1-3,22,80"), [1, 2, 3, 22, 80])

    def test_out_of_bounds(self):
        for spec in ("0", "65536", "100-50", "70000-70001"):
            with self.assertRaises(ValueError):
                scanner.parse_ports(spec)

    def test_invalid(self):
        for spec in ("", "abc", "80-abc"):
            with self.assertRaises(ValueError):
                scanner.parse_ports(spec)


class TestGetService(unittest.TestCase):
    def test_known_port_returns_string(self):
        self.assertIsInstance(scanner.get_service(22, "tcp"), str)

    def test_unknown_port(self):
        self.assertEqual(scanner.get_service(65000, "tcp"), "unknown")


class TestGuessOS(unittest.TestCase):
    def test_linux(self):
        self.assertIn("Linux", scanner.guess_os(64))
        self.assertIn("Linux", scanner.guess_os(50))

    def test_windows(self):
        self.assertIn("Windows", scanner.guess_os(128))
        self.assertIn("Windows", scanner.guess_os(110))

    def test_network_device(self):
        self.assertIn("Network device", scanner.guess_os(255))
        self.assertIn("Network device", scanner.guess_os(240))

    def test_none(self):
        self.assertEqual(scanner.guess_os(None), "unknown")

    def test_boundaries(self):
        self.assertIn("Linux", scanner.guess_os(64))
        self.assertIn("Windows", scanner.guess_os(65))
        self.assertIn("Windows", scanner.guess_os(128))
        self.assertIn("Network device", scanner.guess_os(129))


class TestClassifyTCPFlags(unittest.TestCase):
    def test_syn_ack_open(self):
        self.assertEqual(scanner.classify_tcp_flags(0x12), "open")

    def test_rst_ack_closed(self):
        self.assertEqual(scanner.classify_tcp_flags(0x14), "closed")

    def test_other_filtered(self):
        self.assertEqual(scanner.classify_tcp_flags(0x10), "filtered")

    def test_none_filtered(self):
        self.assertEqual(scanner.classify_tcp_flags(None), "filtered")


class TestClassifyUDPReply(unittest.TestCase):
    def test_no_reply_open_filtered(self):
        self.assertEqual(scanner.classify_udp_reply(None, None), "open|filtered")

    def test_port_unreachable_closed(self):
        self.assertEqual(scanner.classify_udp_reply(3, 3), "closed")

    def test_other_unreachable_filtered(self):
        self.assertEqual(scanner.classify_udp_reply(3, 1), "filtered")
        self.assertEqual(scanner.classify_udp_reply(11, 0), "filtered")


class TestProbes(unittest.TestCase):
    def test_icmp_alive_with_ttl(self):
        reply = FakeReply(FakeIP={"ttl": 64}, FakeICMP={"type": 0})
        with with_scapy(reply):
            self.assertEqual(scanner.icmp_probe("192.168.221.2", 1.0), (True, 64))

    def test_icmp_dead(self):
        with with_scapy(None):
            self.assertEqual(scanner.icmp_probe("192.168.221.99", 1.0), (False, None))

    def test_icmp_wrong_type_dead(self):
        reply = FakeReply(FakeIP={"ttl": 64}, FakeICMP={"type": 3})
        with with_scapy(reply):
            self.assertEqual(scanner.icmp_probe("192.168.221.2", 1.0), (False, None))

    def test_tcp_syn_open(self):
        with with_scapy(FakeReply(FakeTCP={"flags": 0x12})):
            self.assertEqual(scanner.tcp_syn_probe("1.2.3.4", 80, 1.0), "open")

    def test_tcp_syn_closed(self):
        with with_scapy(FakeReply(FakeTCP={"flags": 0x14})):
            self.assertEqual(scanner.tcp_syn_probe("1.2.3.4", 80, 1.0), "closed")

    def test_tcp_syn_filtered(self):
        with with_scapy(None):
            self.assertEqual(scanner.tcp_syn_probe("1.2.3.4", 80, 1.0), "filtered")

    def test_udp_open_filtered(self):
        with with_scapy(None):
            self.assertEqual(scanner.udp_probe("1.2.3.4", 53, 1.0), "open|filtered")

    def test_udp_closed(self):
        with with_scapy(FakeReply(FakeICMP={"type": 3, "code": 3})):
            self.assertEqual(scanner.udp_probe("1.2.3.4", 53, 1.0), "closed")

    def test_udp_filtered(self):
        with with_scapy(FakeReply(FakeICMP={"type": 3, "code": 1})):
            self.assertEqual(scanner.udp_probe("1.2.3.4", 53, 1.0), "filtered")

    def test_probe_oserror_handled(self):
        with with_scapy(sr1_side_effect=OSError("perm")):
            self.assertEqual(scanner.tcp_syn_probe("1.2.3.4", 80, 1.0), "filtered")
            self.assertEqual(scanner.udp_probe("1.2.3.4", 53, 1.0), "open|filtered")
            self.assertEqual(scanner.icmp_probe("1.2.3.4", 1.0), (False, None))


class TestScan(unittest.TestCase):
    def test_icmp_mode(self):
        with mock.patch.object(scanner, "icmp_probe", return_value=(True, 64)):
            res = scanner.scan(["1.1.1.1", "2.2.2.2"], "icmp", [], 1.0, 5)
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0]["ttl"], 64)

    def test_os_mode_adds_os_field(self):
        with mock.patch.object(scanner, "icmp_probe", return_value=(True, 128)):
            res = scanner.scan(["1.1.1.1"], "os", [], 1.0, 5)
        self.assertEqual(len(res), 1)
        self.assertIn("Windows", res[0]["os"])

    def test_icmp_filters_dead(self):
        with mock.patch.object(scanner, "icmp_probe", return_value=(False, None)):
            res = scanner.scan(["1.1.1.1"], "icmp", [], 1.0, 5)
        self.assertEqual(res, [])

    def test_tcp_mode_all_states(self):
        with mock.patch.object(scanner, "tcp_syn_probe", side_effect=["open", "closed", "filtered"]):
            res = scanner.scan(["1.1.1.1"], "tcp", [22, 80, 443], 1.0, 5)
        states = sorted(r["state"] for r in res)
        self.assertEqual(states, ["closed", "filtered", "open"])

    def test_udp_mode(self):
        with mock.patch.object(scanner, "udp_probe", return_value="open|filtered"):
            res = scanner.scan(["1.1.1.1"], "udp", [53], 1.0, 5)
        self.assertEqual(res[0]["state"], "open|filtered")


class TestFormatOutput(unittest.TestCase):
    def test_json(self):
        rows = [{"ip": "1.1.1.1", "port": 22, "state": "open", "service": "ssh"}]
        out = scanner.format_output(rows, "tcp", "json")
        self.assertEqual(json.loads(out), rows)

    def test_csv(self):
        rows = [{"ip": "1.1.1.1", "ttl": 64, "os": "Linux/Unix (TTL~64)"}]
        out = scanner.format_output(rows, "os", "csv")
        self.assertEqual(out.splitlines()[0], "ip,ttl,os")

    def test_csv_empty(self):
        self.assertEqual(scanner.format_output([], "tcp", "csv"), "")

    def test_text_tcp(self):
        rows = [{"ip": "1.1.1.1", "port": 22, "state": "open", "service": "ssh"}]
        out = scanner.format_output(rows, "tcp", "text")
        self.assertIn("open", out)
        self.assertIn("22", out)

    def test_text_os(self):
        rows = [{"ip": "1.1.1.1", "ttl": 64, "os": "Linux/Unix (TTL~64)"}]
        out = scanner.format_output(rows, "os", "text")
        self.assertIn("ttl=64", out)
        self.assertIn("Linux", out)


class TestMainValidation(unittest.TestCase):
    def test_bad_target_returns_2(self):
        with mock.patch.object(scanner, "check_root", return_value=(True, "")):
            self.assertEqual(scanner.main(["not-an-ip"]), 2)

    def test_bad_timeout_returns_2(self):
        with mock.patch.object(scanner, "check_root", return_value=(True, "")):
            self.assertEqual(scanner.main(["1.1.1.1", "-t", "0"]), 2)

    def test_no_root_returns_1(self):
        with mock.patch.object(scanner, "check_root", return_value=(False, "no root")):
            self.assertEqual(scanner.main(["1.1.1.1"]), 1)

    def test_too_many_jobs_returns_2(self):
        with mock.patch.object(scanner, "check_root", return_value=(True, "")):
            self.assertEqual(scanner.main(["192.168.1.0/24", "-p", "1-1000"]), 2)


if __name__ == "__main__":
    unittest.main()
