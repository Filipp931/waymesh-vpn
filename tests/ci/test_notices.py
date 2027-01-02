"""With frozen Linux dependencies, run python3 -m unittest discover -s tests/ci."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.ci.notices import dependencies, missing_license


class NoticeTests(unittest.TestCase):
    def test_asn1_impl(self):
        packages = dependencies("waymesh-relay", "x86_64-unknown-linux-gnu")
        impl = packages["asn1-rs-impl-0.2.0"]
        root = Path(impl["manifest_path"]).parent
        parent = Path(packages["asn1-rs-0.7.2"]["manifest_path"]).parent
        with TemporaryDirectory() as tmp:
            copy = Path(tmp)
            roots = {parent.name: copy}
            names = ("LICENSE-APACHE", "LICENSE-MIT")
            for name in names:
                (copy / name).write_bytes((parent / name).read_bytes())
            docs = missing_license(impl, root, roots, None)
            self.assertCountEqual(docs.values(), [(parent / name).read_text() for name in names])
            with self.assertRaises(ValueError):
                missing_license(dict(impl, version="0.2.1"), root, roots, None)
            for name in names:
                path = copy / name
                path.write_bytes(b"wrong license")
                with self.assertRaises(ValueError):
                    missing_license(impl, root, roots, None)
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    missing_license(impl, root, roots, None)
                path.write_bytes((parent / name).read_bytes())
