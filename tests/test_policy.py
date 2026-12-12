import copy
import json
from pathlib import Path
import unittest

from scripts.evaluate import assess

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "controls.json").read_text())
IMAGE_ID = "sha256:" + "a" * 64
IMAGE = [{"Id": IMAGE_ID, "Config": {"User": "10001:10001", "ExposedPorts": {"8080/tcp": {}}, "Healthcheck": {"Test": ["CMD", "check"]}}}]
SCAN = {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"ImageID": IMAGE_ID}, "Results": [{"Target": "demo", "Class": "os-pkgs", "Vulnerabilities": []}]}


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.image = copy.deepcopy(IMAGE)
        self.scan = copy.deepcopy(SCAN)

    def test_passing_evidence(self):
        self.assertTrue(assess(POLICY, self.image, self.scan)["pass"])

    def test_root_is_rejected(self):
        self.image[0]["Config"]["User"] = "0:0"
        self.assertFalse(assess(POLICY, self.image, self.scan)["pass"])

    def test_unexpected_port(self):
        self.image[0]["Config"]["ExposedPorts"]["22/tcp"] = {}
        self.assertFalse(assess(POLICY, self.image, self.scan)["pass"])

    def test_disabled_healthcheck(self):
        self.image[0]["Config"]["Healthcheck"]["Test"] = ["NONE"]
        self.assertFalse(assess(POLICY, self.image, self.scan)["pass"])

    def test_scan_must_match_image(self):
        self.scan["Metadata"]["ImageID"] = "sha256:" + "b" * 64
        self.assertFalse(assess(POLICY, self.image, self.scan)["pass"])

    def test_high_finding_blocks(self):
        self.scan["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "DEMO-001", "Severity": "HIGH", "PkgName": "example-package", "FixedVersion": "2.0"}]
        self.assertFalse(assess(POLICY, self.image, self.scan)["pass"])

    def test_medium_finding_is_not_a_gate_failure(self):
        self.scan["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "DEMO-002", "Severity": "MEDIUM", "PkgName": "example-package"}]
        self.assertTrue(assess(POLICY, self.image, self.scan)["pass"])

    def test_unfixed_critical_remains_in_raw_report(self):
        self.scan["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "DEMO-003", "Severity": "CRITICAL", "PkgName": "example-package"}]
        self.assertTrue(assess(POLICY, self.image, self.scan)["pass"])

    def test_empty_scan_fails_closed(self):
        self.scan["Results"] = []
        with self.assertRaises(ValueError):
            assess(POLICY, self.image, self.scan)

    def test_invalid_finding_fails_closed(self):
        self.scan["Results"][0]["Vulnerabilities"] = [{}]
        with self.assertRaises(ValueError):
            assess(POLICY, self.image, self.scan)
