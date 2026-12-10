import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import repart


class ConfigureNetworkTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-network-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.interfaces = root / "interfaces"
        interface = self.interfaces / "enp1s0"
        (interface / "device").mkdir(parents=True)
        (interface / "address").write_text("02:00:00:00:00:01\n")
        self.runtime = root / "run/repart"
        self.resolver = root / "resolv.conf"

    def test_static_settings_are_reapplied_on_each_recovery_attempt(self):
        plan = {"network": {
            "mac": "02:00:00:00:00:01",
            "address": "192.0.2.10/24",
            "gateway": "192.0.2.1",
            "dns": ["192.0.2.53"],
        }}
        with mock.patch.object(repart, "run") as run:
            for _ in range(2):
                repart.configure_network(plan, interfaces=self.interfaces, runtime=self.runtime,
                                          resolver=self.resolver)

        self.assertEqual(self.resolver.read_text(), "nameserver 192.0.2.53\n")
        self.assertEqual(sum(call.args[:3] == ("ip", "link", "set") for call in run.call_args_list), 2)
        self.assertEqual(sum(call.args[:3] == ("ip", "address", "replace") for call in run.call_args_list), 2)

    def test_native_dhclient_is_selected_when_udhcpc_is_unavailable(self):
        plan = {"network": {}}
        with (mock.patch.object(repart, "run") as run,
              mock.patch.object(repart.shutil, "which",
                                side_effect=lambda name: None if name == "udhcpc" else "/usr/sbin/dhclient"),
              mock.patch.object(repart, "_interface_has_ipv4", side_effect=(False, True))):
            repart.configure_network(plan, interfaces=self.interfaces, runtime=self.runtime,
                                     resolver=self.resolver)

        call = next(call for call in run.call_args_list if call.args[0] == "dhclient")
        self.assertEqual(call.args[1:4], ("-1", "-v", "-pf"))
        self.assertEqual(call.args[4], self.runtime / "dhclient-enp1s0.pid")
        self.assertEqual(call.args[5], "-sf")
        self.assertEqual(call.args[6:], ("/usr/lib/repart/dhcp", "enp1s0"))

    def test_a_failed_dhcp_attempt_can_be_retried_on_the_next_invocation(self):
        plan = {"network": {}}
        def fail_udhcpc(*arguments, **kwargs):
            if arguments[0] == "udhcpc":
                raise subprocess.CalledProcessError(1, arguments)
            return subprocess.CompletedProcess(arguments, 0)

        with (mock.patch.object(repart, "run", side_effect=fail_udhcpc),
              mock.patch.object(repart.shutil, "which",
                                side_effect=lambda name: "/usr/bin/udhcpc" if name == "udhcpc" else None),
              mock.patch.object(repart, "_interface_has_ipv4", return_value=False)):
            with self.assertRaisesRegex(ValueError, "no eligible interface"):
                repart.configure_network(plan, interfaces=self.interfaces, runtime=self.runtime,
                                         resolver=self.resolver)

        with (mock.patch.object(repart, "run") as run,
              mock.patch.object(repart.shutil, "which",
                                side_effect=lambda name: "/usr/bin/udhcpc" if name == "udhcpc" else None),
              mock.patch.object(repart, "_interface_has_ipv4", side_effect=(False, True))):
            repart.configure_network(plan, interfaces=self.interfaces, runtime=self.runtime,
                                     resolver=self.resolver)

        self.assertTrue(any(call.args[0] == "udhcpc" for call in run.call_args_list))

    def test_explicit_mac_must_match_a_hardware_interface(self):
        with mock.patch.object(repart, "run"):
            with self.assertRaisesRegex(ValueError, "no eligible interface"):
                repart.configure_network({"network": {"mac": "02:00:00:00:00:02"}},
                                         interfaces=self.interfaces, runtime=self.runtime,
                                         resolver=self.resolver)


if __name__ == "__main__":
    unittest.main()
