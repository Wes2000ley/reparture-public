from pathlib import Path
import tempfile
import unittest
from unittest import mock

import production
from test_production import plan_fixture


STOCK_SHOW_OUTPUT = """\
ExecStart={ path=/bin/sh ; argv[]=/bin/sh -c echo add > /sys/class/fc/fc_udev_device/nvme_discovery ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
Environment=
PassEnvironment=
UnsetEnvironment=
WorkingDirectory=
RootDirectory=
RootImage=
User=
Group=
Before=local-fs-pre.target
After=systemd-udevd.service system.slice systemd-journald.socket
LoadState=loaded
FragmentPath=/usr/lib/systemd/system/nvmefc-boot-connections.service
DropInPaths=
UnitFileState=enabled
NeedDaemonReload=no
"""


class NvmefcSystemdShowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repart-nvmefc-show-")
        self.root = Path(self.temporary.name)
        unit = self.root / production.NVMEFC_BOOT_FRAGMENT.lstrip("/")
        unit.parent.mkdir(parents=True)
        unit.write_text(
            "[Unit]\n"
            "Description=Auto-connect to subsystems on FC-NVMe devices found during boot\n"
            f"ConditionPathExists={production.NVMEFC_DISCOVERY_PATH}\n"
            "DefaultDependencies=no\n"
            "After=systemd-udevd.service\n"
            "Before=local-fs-pre.target\n"
            "[Service]\n"
            "ProtectSystem=full\n"
            "ProtectHome=true\n"
            "Type=oneshot\n"
            f'ExecStart=/bin/sh -c "{production.NVMEFC_DISCOVERY_COMMAND}"\n'
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        shell = self.root / "bin/sh"
        shell.parent.mkdir(parents=True)
        shell.write_text("#!/bin/sh\nexit 0\n")
        shell.chmod(0o755)

    def tearDown(self):
        self.temporary.cleanup()

    def _verify(self, show_output):
        def capture(*arguments):
            if arguments == ("systemctl", "show-environment"):
                return ""
            if arguments[:2] == ("systemctl", "show"):
                return show_output
            if arguments[:2] == ("rpm", "-qf"):
                return "nvme-cli\n"
            if arguments[:2] == ("rpm", "-Vf"):
                return ""
            raise AssertionError(arguments)

        with mock.patch.object(production, "capture", side_effect=capture):
            production._verify_nvmefc_boot_service(self.root, plan_fixture())

    def test_stock_unit_accepts_systemctl_omitting_empty_optional_properties(self):
        self._verify(STOCK_SHOW_OUTPUT)

    def test_missing_fragment_provenance_still_refuses(self):
        output = STOCK_SHOW_OUTPUT.replace(
            "FragmentPath=/usr/lib/systemd/system/nvmefc-boot-connections.service\n", "")
        with self.assertRaisesRegex(ValueError, "did not report the properties needed"):
            self._verify(output)

    def test_reported_nonempty_optional_exec_hook_still_refuses(self):
        output = STOCK_SHOW_OUTPUT + (
            "ExecStartPre={ path=/usr/local/bin/extra ; "
            "argv[]=/usr/local/bin/extra ; ignore_errors=no }\n")
        with self.assertRaisesRegex(ValueError, "unqualified ExecStartPre configuration"):
            self._verify(output)


if __name__ == "__main__":
    unittest.main()
