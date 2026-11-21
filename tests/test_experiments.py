"""
New file: tests for the simulation experiments (simulation/experiments.py).

Runs a very small set of real simulations (6 peers, monitor on and off)
and checks the CSV files, the averages and, if matplotlib is
installed, the plots.
"""

import csv
import os
import shutil
import tempfile
import unittest

from simulation import experiments

FAST = dict(warmup=1.0, attack_interval=0.5, traffic_rate=4.0, attack_types=["replay", "tamper"])


class TestExperiments(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp()
        cls.rows = experiments.run_all([6], [34], repeats=1, duration=6.0, out_dir=cls.out, **FAST)
        cls.summary = experiments.summarise(cls.rows)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def test_one_row_per_run(self):
        self.assertEqual([r["monitor"] for r in self.rows], ["on", "off"])
        with open(os.path.join(self.out, "runs.csv"), encoding="utf-8") as file:
            self.assertEqual(len(list(csv.DictReader(file))), 2)

    def test_same_seed_for_monitor_on_and_off(self):
        self.assertEqual(self.rows[0]["seed"], self.rows[1]["seed"])
        self.assertEqual(self.rows[0]["attackers"], 2)

    def test_monitor_on_detects_and_off_does_not(self):
        on, off = self.rows
        self.assertEqual(on["detection_rate"], 1.0)
        self.assertEqual(on["false_positive_rate"], 0.0)
        self.assertEqual(off["detected"], 0)

    def test_summary_averages(self):
        self.assertEqual(len(self.summary), 2)
        path = experiments.save_summary(self.summary, self.out)
        with open(path, encoding="utf-8") as file:
            self.assertEqual(len(list(csv.DictReader(file))), 2)

    def test_attack_phase_delivery(self):
        timeline = [{"t": 0, "sent": 0, "delivered": 0}, {"t": 2, "sent": 10, "delivered": 10},
                    {"t": 5, "sent": 30, "delivered": 20}]
        self.assertEqual(experiments.attack_phase_delivery(timeline, 2), 0.5)
        self.assertIsNone(experiments.attack_phase_delivery(timeline[:1], 2))

    def test_plots(self):
        try:
            import matplotlib  # noqa: F401
        except ImportError:
            self.skipTest("matplotlib not installed")
        files = experiments.plot(self.summary, self.out)
        self.assertEqual(len(files), 4)
        self.assertTrue(all(os.path.getsize(f) > 0 for f in files))


if __name__ == "__main__":
    unittest.main()
