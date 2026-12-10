import tempfile
import unittest
from pathlib import Path
from unittest import mock

import production


TRANSACTION = "0123456789abcdef0123456789abcdef"


class DynamicServiceInventoryTests(unittest.TestCase):
    def test_generated_transient_and_template_services_are_gated(self):
        plan = {
            "transaction": TRANSACTION,
            "production": {"units": []},
            "security": {},
        }
        inventory = "\n".join((
            "systemd-udevd.service static",
            "generated-workload.service generated",
            "transient-workload.service transient",
            "worker@.service static",
        ))

        with mock.patch.object(production, "capture", side_effect=(
                inventory, "Names=systemd-udevd.service")):
            discovered = production._discover_service_fence(plan)

        self.assertEqual(discovered, [
            "generated-workload.service",
            "transient-workload.service",
            "worker@.service",
        ])

        with tempfile.TemporaryDirectory(prefix="repart-activation-units-") as directory:
            paths = production._unit_paths(plan, Path(directory), discovered)

        self.assertEqual(set(paths["dropins"]), set(discovered))
        self.assertEqual(paths["dropins"]["worker@.service"].name,
                         f"90-repart-{TRANSACTION}.conf")

    def test_unmatched_generated_or_transient_service_in_boot_graph_fails_closed(self):
        plan = {
            "transaction": TRANSACTION,
            "production": {"units": []},
            "security": {},
        }

        for unit in ("generated-workload.service", "transient-workload.service"):
            with self.subTest(unit=unit), self.assertRaisesRegex(
                    ValueError, "unapproved unit before admission"):
                production._check_admission_graph(
                    plan,
                    TRANSACTION,
                    ["local-fs.target", "systemd-remount-fs.service",
                     "systemd-udevd.service", "systemd-udev-trigger.service",
                     f"repart-admission-{TRANSACTION}.service", unit],
                )


if __name__ == "__main__":
    unittest.main()
