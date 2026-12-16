import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def edid(name, extensions=0):
    data = bytearray(128)
    data[:8] = bytes.fromhex("00ffffffffffff00")
    data[54:59] = bytes.fromhex("000000fc00")
    data[59:72] = name.encode().ljust(13, b" ")
    data[126] = extensions
    data[127] = -sum(data) % 256
    return bytes(data) + bytes(128 * extensions)


def output(port, data):
    lines = "".join("\t\t" + data[i:i+16].hex() + "\n" for i in range(0, len(data), 16))
    return f"{port} connected 1920x1080+0+0\n\tEDID:\n{lines}"


class MonitorTests(unittest.TestCase):
    def setUp(self):
        manifest = Path(__file__).with_name("hardware_inventory.pp").read_text()
        script = manifest.split("@(COLLECTOR),\n", 1)[1].split("\nstatus, printers =", 1)[0]
        agent = {}
        exec(script, agent)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.collect = lambda: agent["monitors"](self.root)
        mock = patch("subprocess.run")
        self.run = mock.start()
        self.addCleanup(mock.stop)
        self.run.return_value.returncode = 0
        self.run.return_value.stdout = ""

    def connect(self, port, data=b""):
        path = self.root / ("card0-" + port)
        path.mkdir()
        (path / "status").write_text("connected\n")
        (path / "edid").write_bytes(data)

    def test_lightdm(self):
        self.connect("DVI-D-1")
        self.connect("HDMI-A-1")
        self.run.return_value.stdout = (
            output("HDMI-0", edid("DELL SE2417HG", 1)) +
            "DP-0 disconnected\n" + output("DVI-D-0", edid("ASUS VS247")))
        self.assertEqual(self.collect(), ["ASUS VS247 [DVI-D-1]", "DELL SE2417HG [HDMI-A-1]"])
        self.run.assert_called_once()
        args, kwargs = self.run.call_args
        self.assertEqual(args[0], ["xrandr", "--props"])
        self.assertEqual(kwargs["env"]["DISPLAY"], ":0")
        self.assertEqual(kwargs["env"]["XAUTHORITY"], "/var/run/lightdm/root/:0")

    def test_sysfs_priority(self):
        self.connect("DP-1", edid("Original"))
        self.assertEqual(self.collect(), ["Original [DP-1]"])
        self.run.assert_not_called()
        self.connect("HDMI-A-1", bytes(128))
        self.run.return_value.stdout = output("DP-1", edid("Other")) + output("HDMI-0", edid("Original"))
        self.assertEqual(self.collect(), ["Original [DP-1]", "Original [HDMI-A-1]"])

    def test_no_drm(self):
        self.run.return_value.stdout = output("HDMI-0", edid("ASUS VS247"))
        self.assertEqual(self.collect(), ["ASUS VS247 [HDMI-0]"])

    def test_unavailable_or_invalid(self):
        self.connect("DP-1")
        self.run.return_value.stdout = output("DP-0", edid("Invalid")[:-1] + b"\x00")
        for error in (None, FileNotFoundError(), subprocess.TimeoutExpired("xrandr", 4)):
            self.run.side_effect = error
            self.assertEqual(self.collect(), ["Unknown [DP-1]"])
        self.run.side_effect = None
        self.run.return_value.returncode = 1
        self.run.return_value.stdout = output("DP-0", edid("Ignored"))
        self.assertEqual(self.collect(), ["Unknown [DP-1]"])

    def test_ambiguous_ports(self):
        self.connect("DP-1")
        self.connect("DP-2")
        self.run.return_value.stdout = output("DP-0", edid("A")) + output("DP-1", edid("B"))
        self.assertEqual(self.collect(), ["A [DP-0]", "B [DP-1]"])
        (self.root / "card0-DP-1" / "edid").write_bytes(edid("Known"))
        self.assertEqual(self.collect(), ["Known [DP-1]", "Unknown [DP-2]"])
