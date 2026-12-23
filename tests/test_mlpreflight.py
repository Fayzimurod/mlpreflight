import collections, contextlib, io, json, os, pickle, struct, sys, tempfile, types, unittest, zipfile
from unittest import mock

import mlpreflight as m
from mlpreflight.cli import main


class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


class Tests(unittest.TestCase):
    def levels(self, data):
        return {f["level"] for f in m.check_blob("x", data)}

    def test_malicious_every_protocol(self):
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
            self.assertIn("DANGER", self.levels(pickle.dumps(Evil(), protocol)), protocol)

    def test_plain_data_is_clean(self):
        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            data = pickle.dumps(collections.OrderedDict(a=[1, 2.5, "x", (None, True)]), protocol)
            self.assertEqual(m.check_blob("x", data), [], protocol)

    def test_zip_and_broken(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("model/data.pkl", pickle.dumps(Evil()))
        self.assertIn("DANGER", self.levels(buf.getvalue()))
        self.assertIn("UNVERIFIED", self.levels(b"not a pickle"))

    def test_secret(self):
        self.assertTrue(m.check_text("a.py", "t = 'hf_" + "a" * 34 + "'"))

    def test_clean_and_leak(self):
        with tempfile.TemporaryDirectory() as d:
            def write(name, text):
                path = os.path.join(d, name)
                with open(path, "w") as f:
                    f.write(text)
                return path
            nb = write("n.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": [],
                       "outputs": [{"text": "private"}], "execution_count": 1}]}))
            m.clean_notebook(nb)
            with open(nb) as f:
                self.assertNotIn("private", f.read())
            train = write("train.csv", "id,x,y\n1,5,0\n2,6,1\n")
            test = write("test.csv", "id,x,y\n9,5,0\n8,7,1\n")
            self.assertEqual(m.leak(train, test, ["id"]), (1, 2, 0))


class TorchLayout(unittest.TestCase):
    def setUp(self):
        torch, utils = types.ModuleType("torch"), types.ModuleType("torch._utils")
        torch.FloatStorage = type("FloatStorage", (), {"__module__": "torch", "__qualname__": "FloatStorage"})
        utils.__name__ = "torch._utils"

        def _rebuild_tensor_v2(*args):
            pass
        _rebuild_tensor_v2.__module__ = "torch._utils"
        _rebuild_tensor_v2.__qualname__ = "_rebuild_tensor_v2"
        utils._rebuild_tensor_v2 = _rebuild_tensor_v2
        torch._utils = utils
        patcher = mock.patch.dict(sys.modules, {"torch": torch, "torch._utils": utils})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.torch, self.utils = torch, utils

    def dump(self, obj, protocol=2):
        torch, utils = self.torch, self.utils

        class Ref:
            pass

        class Tensor:
            def __reduce__(self):
                ref = Ref()
                ref.key = "0"
                return (utils._rebuild_tensor_v2, (ref, 0, (4, 8), (8, 1), False, collections.OrderedDict()))

        class Pickler(pickle.Pickler):
            def persistent_id(self, o):
                return ("storage", torch.FloatStorage, o.key, "cpu", 32) if isinstance(o, Ref) else None

        buf = io.BytesIO()
        Pickler(buf, protocol).dump(collections.OrderedDict(weight=Tensor(), bias=Tensor()) if obj is None else obj)
        return buf.getvalue()

    def test_new_zip_format_is_clean(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("archive/data.pkl", self.dump(None))
            z.writestr("archive/data/0", b"\x80\x02" + bytes(range(200)))
            z.writestr("archive/version", "3\n")
        self.assertEqual(m.check_blob("model.pt", buf.getvalue()), [])

    def test_legacy_format_is_clean_and_evil_is_found(self):
        def legacy(main_bytes):
            out = io.BytesIO()
            for part in (0x1950a86a20f9469cfc6c, 1001, {"little_endian": True}):
                pickle.dump(part, out, 2)
            out.write(main_bytes)
            pickle.dump(["0"], out, 2)
            for numel in (128, 640, 1, 99):
                out.write(struct.pack("<q", numel) + bytes(numel * 4))
            return out.getvalue()
        self.assertEqual(m.check_blob("old.pt", legacy(self.dump(None))), [])
        evil = self.dump(collections.OrderedDict(x=Evil()))
        self.assertIn("DANGER", {f["level"] for f in m.check_blob("old.pt", legacy(evil))})

    def test_evil_inside_new_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("archive/data.pkl", self.dump(collections.OrderedDict(x=Evil())))
        self.assertIn("DANGER", {f["level"] for f in m.check_blob("model.pt", buf.getvalue())})


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, data, mode="wb"):
        path = os.path.join(self.tmp.name, name)
        with open(path, mode) as f:
            f.write(data)
        return path

    def run_main(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(list(args))
        return code, out.getvalue()

    def test_allow_and_trust_hide_review_but_never_danger(self):
        import fractions
        ok = self.write("f.pkl", pickle.dumps(fractions.Fraction(1, 2)))
        self.assertEqual(self.run_main("scan", ok)[0], 1)
        self.assertEqual(self.run_main("scan", ok, "--allow", "fractions.Fraction")[0], 0)
        self.assertEqual(self.run_main("scan", ok, "--trust", "fractions")[0], 0)
        bad = self.write("e.pkl", pickle.dumps(Evil()))
        for flag in (("--trust", "builtins"), ("--trust", "posix"), ("--allow", "builtins.eval")):
            self.assertEqual(self.run_main("scan", bad, *flag)[0], 1)

    def test_notes_do_not_fail_but_are_reported(self):
        risky = self.write("a.py", "import torch\nm = torch.load('x.pt')\n", "w")  # preflight:ignore
        safe = self.write("b.py", "import torch\nm = torch.load('x.pt', weights_only=True)\n", "w")
        code, out = self.run_main("scan", risky)
        self.assertEqual(code, 0)
        self.assertIn("NOTE", out)
        self.assertNotIn("NOTE", self.run_main("scan", safe)[1])

    def test_unreadable_file_is_reported_not_fatal(self):
        path = self.write("a.pkl", b"x")
        with mock.patch("builtins.open", side_effect=PermissionError):
            found = m.scan(path)
        self.assertEqual([f["level"] for f in found], ["UNVERIFIED"])

    def test_many_paths_and_errors(self):
        a = self.write("a.pkl", pickle.dumps(Evil()))
        b = self.write("b.txt", "hello", "w")
        self.assertEqual(self.run_main("scan", b, a)[0], 1)
        self.assertEqual(self.run_main("scan", b)[0], 0)
        self.assertEqual(self.run_main("scan", os.path.join(self.tmp.name, "nope"))[0], 2)

    def test_leak_normalizes_and_finds_conflicts(self):
        train = self.write("tr.csv", "id,x,city,y\n1,0.5,Paris,0\n2,7,Rome,1\n", "w")
        test = self.write("te.csv", "id,x,city,y\n9,0.5000001, paris ,1\n8,3,Oslo,0\n", "w")
        self.assertEqual(m.leak(train, test, ["id"], "y"), (1, 2, 1))
        self.assertEqual(m.leak(train, test, ["id"]), (0, 2, 0))
        with self.assertRaises(ValueError):
            m.leak(train, test, ["nope"])


if __name__ == "__main__":
    unittest.main()
