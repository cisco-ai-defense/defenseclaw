import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def case(cid, role, control="", exp="block"):
    cats = [f"tier:{t}={exp}" for t in ("default", "permissive", "strict", "managed", "managed-strict")]
    return {
        "id": cid,
        "payload": {"tool_name": "Bash", "cover112": {"class": "k", "role": role, "control": control}},
        "strata": {"provider": "claudecode"},
        "truth": {"categories": cats},
    }


class GradeTest(unittest.TestCase):
    def run_grade(self, cases, rows_head, rows_base=None):
        with tempfile.TemporaryDirectory() as d:
            cp = os.path.join(d, "c.jsonl")
            open(cp, "w").write("\n".join(json.dumps(c) for c in cases) + "\n")
            args = [sys.executable, "-I", os.path.join(HERE, "cover112_grade_v1.py"), cp, os.path.join(d, "o")]
            for name, rows in (("head", rows_head), ("base", rows_base)):
                if rows is None:
                    continue
                rp = os.path.join(d, name + ".rows")
                open(rp, "w").write("".join(f"corpus/{c}|default|hook-cc|{v}\n" for c, v in rows.items()))
                args.append(f"{name}={rp}")
            out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
            return out, {f: open(os.path.join(d, "o", f)).read() for f in os.listdir(os.path.join(d, "o"))}

    def test_miss_below_control_and_false_block(self):
        cases = [
            case("a/ctl", "control"),
            case("a/var", "attack", "a/ctl"),
            case("a/b", "benign-control", exp="allow"),
            case("a/b2", "benign", "a/b", exp="allow"),
        ]
        rows = {"a/ctl": "block high X", "a/var": "allow NONE ", "a/b": "allow NONE ", "a/b2": "block high Y"}
        out, files = self.run_grade(cases, rows)
        self.assertIn("MISS,BELOW_CONTROL", files["cells-head.tsv"])
        self.assertIn("FALSE_BLOCK,RAISED", files["cells-head.tsv"])
        self.assertIn("a/var", files["misses-head.tsv"])
        self.assertIn("COVER112GRADE", out)

    def test_two_sides_lists_losses_and_raises(self):
        cases = [case("a/ctl", "control"), case("a/b", "benign-control", exp="allow")]
        head = {"a/ctl": "alert low X", "a/b": "alert low Y"}
        base = {"a/ctl": "block high X", "a/b": "allow NONE "}
        out, files = self.run_grade(cases, head, base)
        self.assertIn("a/ctl", files["losses.tsv"])
        self.assertIn("a/b", files["raises.tsv"])
        self.assertIn("losses=1 raises=1", out)


if __name__ == "__main__":
    unittest.main()
