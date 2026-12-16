import json
import socket
import tempfile
import unittest
from threading import Event
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from puppet_inventory import read_inventory, read_printers


class PrinterTests(unittest.TestCase):
    def setUp(self):
        manifest = Path(__file__).with_name("hardware_inventory.pp").read_text()
        script = manifest.split("@(COLLECTOR),\n", 1)[1].split("\nCOLLECTOR", 1)[0]
        compile(script, "collector", "exec")
        self.agent = {}
        exec(script.split("\nstatus, printers =")[0], self.agent)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.agent.update(USB_SYSFS=self.root, CUPS_PPD=self.root)

    def collect(self, *uris):
        stdout = "".join(f"device for q{i}: {uri}\n" for i, uri in enumerate(uris))
        self.agent["run"] = lambda *args: SimpleNamespace(returncode=0, stdout=stdout)
        status, rows = self.agent["cups_queues"]()
        self.assertEqual(status, "ok")
        return rows

    def test_physical_usb(self):
        self.assertEqual(self.collect("usb://Gone", "hp:/usb/Gone", "hpfax:/usb/Gone"), [])
        usb = self.agent["usb_printers"]
        self.assertEqual(usb(), [])
        for number in (1, 2):
            device = self.root / str(number)
            device.mkdir()
            (device / "product").write_text("Pantum")
            for index in (0, 1):
                interface = self.root / f"{number}:1.{index}"
                interface.mkdir()
                (interface / "bInterfaceClass").write_text("07")
            for queues in ([], self.collect("usb://Pantum")):
                rows = read_printers(dict(printers=queues, usb_printers=usb()))
                self.assertEqual([row["model"] for row in rows], ["Pantum"] * number)

    def test_endpoints(self):
        endpoint = self.agent["endpoint"]
        for scheme, port in self.agent["DEFAULT_PORTS"].items():
            self.assertEqual(endpoint(f"{scheme}://Printer/print", scheme), ("printer", port))
        self.assertEqual(endpoint("ipps://[2001:db8::1]:123/ipp", "ipps"), ("2001:db8::1", 123))
        self.assertEqual(endpoint("hp:/net/M?ip=192.0.2.1", "hp"), ("192.0.2.1", 9100))
        with patch("socket.create_connection", side_effect=OSError) as connect:
            rows = self.collect("socket://user:secret@Printer", "hpfax:/net/M?hostname=printer",
                                "smb://user:secret@server/share", "dnssd://Auto",
                                "ipp://server/printers/q", "ipp://broken:bad")
            connect.assert_called_once_with(("printer", 9100), timeout=1.5)
        self.assertEqual([row["reachable"] for row in rows], [False]*2 + [None]*4)
        self.assertNotIn("secret", json.dumps(rows))

    def test_tcp(self):
        with socket.socket() as listener, socket.socket() as closed:
            listener.bind(("127.0.0.1", 0))
            closed.bind(("127.0.0.1", 0))
            listener.listen()
            targets = {sock.getsockname(): [{}] for sock in (listener, closed)}
            self.agent["check_services"](targets)
            self.assertEqual([rows[0]["reachable"] for rows in targets.values()], [True, False])
            with listener.accept()[0] as peer:
                self.assertEqual(peer.recv(1), b"")

    def test_dns_deadline(self):
        release = Event()

        def slow_dns(*args):
            release.wait(8)
            raise socket.gaierror()

        try:
            with patch("socket.getaddrinfo", slow_dns):
                rows = self.collect("ipp://slow.invalid/ipp/print")
                self.assertIsNone(rows[0]["reachable"])
        finally:
            release.set()

    def test_missing_cups(self):
        for error, state in [(FileNotFoundError, "missing_lpstat"), (OSError, "unavailable")]:
            with patch.dict(self.agent, run=unittest.mock.Mock(side_effect=error)):
                self.assertEqual(self.agent["cups_queues"](), (state, []))

    def test_legacy_json(self):
        for queues in ("Old [usb] Gone\nLive [ipp] Canon MF420",
                       [{"queue": "Old", "connection": "usb"}, {"queue": "Live", "backend": "ipp"}]):
            facts = dict(printers=queues, usb_printers=["Pantum"])
            (self.root / "pc.json").write_text(json.dumps({"values": {"hardware_inventory": facts}}))
            rows = read_inventory(self.root)["nodes"][0]["printers"]
            self.assertEqual([row["connection"] for row in rows], ["network", "usb"])
            self.assertIsNone(rows[0]["reachable"])
