import copy
import gzip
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
        self.layers = [self.make_layer(b"demo base"), self.make_layer(b"demo app")]
        self.layer_paths = ["layers/base.tar", "layers/app.tar"]
        self.diff_ids = ["sha256:" + hashlib.sha256(layer).hexdigest()
                         for layer in self.layers]
        self.config = json.dumps({"rootfs": {"type": "layers", "diff_ids": self.diff_ids}}).encode()
        self.make_archive(self.config)
        image, scan = copy.deepcopy(IMAGE), copy.deepcopy(SCAN)
        image_id = "sha256:" + hashlib.sha256(self.config).hexdigest()
        image[0]["Id"] = scan["Metadata"]["ImageID"] = image_id
        self.write("image.json", image)
        self.write("trivy.json", scan)
        self.write("controls.json", assess(POLICY, image, scan))
        self.write("health.json", {"status": "ok"})
        self.write("sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name":"demo"}]})

    def write(self, name, data):
        (self.root / name).write_text(json.dumps(data))

    @staticmethod
    def make_layer(data):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as tar:
            member = tarfile.TarInfo("example.txt")
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        return output.getvalue()

    def make_archive(self, config, layers=None, paths=None, duplicate=False):
        paths = self.layer_paths if paths is None else paths
        layers = self.layers if layers is None else layers
        manifest = json.dumps([{"Config": "blobs/sha256/config", "Layers": paths}]).encode()
        contents = [("manifest.json", manifest), ("blobs/sha256/config", config)]
        contents.extend(zip(self.layer_paths, layers))
        if duplicate:
            contents.append((self.layer_paths[0], self.layers[0]))
        with tarfile.open(self.archive, "w") as archive:
            for name, data in contents:
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

    def test_passing_candidate_records_evidence_hashes(self):
        candidate = verify(self.archive, self.root, POLICY)
        self.assertTrue(candidate["pass"])
        self.assertEqual(candidate["archive_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertEqual(set(candidate["evidence_sha256"]), set(FILES))
        self.assertEqual(candidate["verified_layer_diff_ids"], self.diff_ids)

    def test_mismatched_archive_is_rejected(self):
        self.make_archive(b'{"test":"different config"}')
        with self.assertRaisesRegex(ValueError, "Archive config did not match"):
            verify(self.archive, self.root, POLICY)

    def test_gzip_compressed_layer_matches_uncompressed_diff_id(self):
        self.make_archive(self.config, layers=[gzip.compress(self.layers[0]), self.layers[1]])
        candidate = verify(self.archive, self.root, POLICY)
        self.assertEqual(candidate["verified_layer_diff_ids"], self.diff_ids)

    def test_modified_layer_with_unchanged_config_is_rejected(self):
        self.make_archive(self.config, layers=[self.make_layer(b"modified"), self.layers[1]])
        with self.assertRaisesRegex(ValueError, "Archive layer 1.*DiffID"):
            verify(self.archive, self.root, POLICY)

    def test_reordered_layers_are_rejected(self):
        self.make_archive(self.config, paths=self.layer_paths[::-1])
        with self.assertRaisesRegex(ValueError, "Archive layer 1.*DiffID"):
            verify(self.archive, self.root, POLICY)

    def test_missing_layer_is_rejected(self):
        self.make_archive(self.config, layers=self.layers[:1])
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous archive entry"):
            verify(self.archive, self.root, POLICY)

    def test_missing_manifest_layer_is_rejected(self):
        self.make_archive(self.config, paths=self.layer_paths[:1])
        with self.assertRaisesRegex(ValueError, "layer count"):
            verify(self.archive, self.root, POLICY)

    def test_duplicate_layer_archive_entry_is_rejected(self):
        self.make_archive(self.config, duplicate=True)
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous archive entry"):
            verify(self.archive, self.root, POLICY)

    def test_corrupt_gzip_layer_is_rejected(self):
        self.make_archive(self.config, layers=[gzip.compress(self.layers[0])[:-5], self.layers[1]])
        with self.assertRaisesRegex(ValueError, "Invalid gzip data"):
            verify(self.archive, self.root, POLICY)

    def test_cli_removes_stale_report_on_layer_tampering(self):
        args = [sys.executable, "-m", "scripts.verify_candidate",
                "--archive", str(self.archive), "--evidence", str(self.root)]
        subprocess.run(args, check=True, capture_output=True)
        self.assertTrue((self.root / "candidate.json").is_file())
        self.make_archive(self.config, layers=[self.make_layer(b"modified"), self.layers[1]])
        result = subprocess.run(args, check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Archive layer 1", result.stderr)
        self.assertFalse((self.root / "candidate.json").exists())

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
