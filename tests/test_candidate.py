import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from scripts.evaluate import assess
from scripts.verify_candidate import FILES, verify
from test_policy import IMAGE, SCAN, POLICY


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / "image.tar"
        self.make_archive(b'{"test":"config"}')
        image, scan = copy.deepcopy(IMAGE), copy.deepcopy(SCAN)
        image_id = "sha256:" + hashlib.sha256(b'{"test":"config"}').hexdigest()
        image[0]["Id"] = scan["Metadata"]["ImageID"] = image_id
        self.write("image.json", image)
        self.write("trivy.json", scan)
        self.write("controls.json", assess(POLICY, image, scan))
        self.write("health.json", {"status": "ok"})
        self.write("sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name":"demo"}]})

    def write(self, name, data):
        (self.root / name).write_text(json.dumps(data))

    def make_archive(self, config):
        with tarfile.open(self.archive, "w") as archive:
            for name, data in (
                ("manifest.json", b'[{"Config":"blobs/sha256/config"}]'),
                ("blobs/sha256/config", config),
            ):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

    def test_passing_candidate_records_evidence_hashes(self):
        candidate = verify(self.archive, self.root, POLICY)
        self.assertTrue(candidate["pass"])
        self.assertEqual(candidate["archive_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertEqual(set(candidate["evidence_sha256"]), set(FILES))

    def test_mismatched_archive_is_rejected(self):
        self.make_archive(b'{"test":"different config"}')
        with self.assertRaisesRegex(ValueError, "Archive config did not match"):
            verify(self.archive, self.root, POLICY)

    def test_mismatched_control_result_is_rejected(self):
        self.write("controls.json", {"pass": True, "controls": []})
        with self.assertRaisesRegex(ValueError, "recorded controls did not match"):
            verify(self.archive, self.root, POLICY)

    def test_empty_sbom_is_rejected(self):
        self.write("sbom.cdx.json", {"bomFormat": "CycloneDX", "components": []})
        with self.assertRaisesRegex(ValueError, "CycloneDX"):
            verify(self.archive, self.root, POLICY)

    def test_cli_removes_stale_report_on_failure(self):
        args = [sys.executable, "-m", "scripts.verify_candidate",
                "--archive", str(self.archive), "--evidence", str(self.root)]
        subprocess.run(args, check=True, capture_output=True)
        self.assertTrue((self.root / "candidate.json").is_file())
        self.write("health.json", {"status": "failed"})
        result = subprocess.run(args, check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("health result", result.stderr)
        self.assertFalse((self.root / "candidate.json").exists())
