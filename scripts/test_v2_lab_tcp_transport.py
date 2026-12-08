#!/usr/bin/env python3
"""Offline safeguards for V2 signed-QC lab transport selection."""
import importlib.util
import pathlib
import unittest

SOURCE = pathlib.Path(__file__).with_name("v2-lab-qc-smoke.py")
spec = importlib.util.spec_from_file_location("v2_lab_qc_smoke", SOURCE)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class SignedQCLabTransportTests(unittest.TestCase):
    def test_explicit_tcp_listen_loopback_only(self):
        node = {"listen": "/ip4/127.0.0.1/udp/19000/quic-v1"}
        self.assertEqual(lab.listen_for_node(node, "tcp"), "/ip4/127.0.0.1/tcp/0")
        self.assertEqual(lab.listen_for_node(node, "quic"), node["listen"])
        with self.assertRaises(ValueError):
            lab.listen_for_node(node, "ws")

    def test_tcp_endpoint_requires_pinned_identity(self):
        info = {"addresses": [
            "/ip4/127.0.0.1/udp/19000/quic-v1/p2p/validpeer",
            "/ip4/127.0.0.1/tcp/19001/p2p/validpeer",
        ]}
        self.assertEqual(lab.endpoint(info, "tcp"), info["addresses"][1])
        self.assertEqual(lab.endpoint(info, "quic"), info["addresses"][0])

    def test_rejects_tcp_claim_for_quic_and_missing_pins(self):
        for addresses in (
            ["/ip4/127.0.0.1/udp/19000/quic-v1/p2p/peer"],
            ["/ip4/127.0.0.1/tcp/19000"],
            ["/ip4/0.0.0.0/tcp/19000/p2p/peer"],
        ):
            with self.subTest(addresses=addresses):
                with self.assertRaises(AssertionError):
                    lab.endpoint({"addresses": addresses}, "tcp")

    def test_rejects_quic_claim_for_tcp_and_wrong_transport(self):
        with self.assertRaises(AssertionError):
            lab.endpoint({"addresses": ["/ip4/127.0.0.1/tcp/9999/p2p/peer"]}, "quic")
        with self.assertRaises(AssertionError):
            lab.endpoint({"addresses": ["/ip4/127.0.0.1/udp/9999/p2p/peer"]}, "quic")
        with self.assertRaises(ValueError):
            lab.endpoint({"addresses": []}, "websocket")


if __name__ == "__main__":
    unittest.main()
