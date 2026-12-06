import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
    def invoke_grader(self, cases, rows_head, rows_base=None, expected=None):
        with tempfile.TemporaryDirectory() as d:
            cp = Path(d, "c.jsonl")
            case_text = cases if isinstance(cases, str) else "".join(json.dumps(c) + "\n" for c in cases)
            cp.write_text(case_text)
            if expected is None:
                keys = [f"corpus/{cid}" for cid in dict.fromkeys(c["id"] for c in cases)]
                expected = [{"keys": keys, "cells": [["default", "hook-cc"]]}]
            cp.with_suffix(".expected.json").write_text(json.dumps(expected))
            output = Path(d, "o")
            args = [sys.executable, "-I", os.path.join(HERE, "cover112_grade_v1.py"), str(cp), str(output)]
            for name, rows in (("head", rows_head), ("base", rows_base)):
                if rows is None:
                    continue
                rp = Path(d, name + ".rows")
                if isinstance(rows, str):
                    rp.write_text(rows)
                else:
                    pairs = rows.items() if isinstance(rows, dict) else rows
                    rp.write_text("".join(f"corpus/{c}|default|hook-cc|{v}\n" for c, v in pairs))
                args.append(f"{name}={rp}")
            result = subprocess.run(args, capture_output=True, text=True)
            files = {f.name: f.read_text() for f in output.glob("*")} if output.exists() else None
            return result, files

    def run_grade(self, cases, rows_head, rows_base=None):
        result, files = self.invoke_grader(cases, rows_head, rows_base)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout, files

    def assert_refused(self, result, files, *messages):
        # An input error ends the run with its message alone, before any
        # output (not even the output directory) is written.
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        for message in messages:
            self.assertIn(message, result.stderr)
        self.assertIsNone(files, "an output directory was written for refused input")

    def assert_invalid_results(self, cases, rows, message):
        self.assert_refused(*self.invoke_grader(cases, rows), message)

    def test_miss_below_control_and_false_block(self):
        cases = [
            case("a/ctl", "control"),
            case("a/var", "attack", "a/ctl"),
            case("a/control-equal", "attack", "a/ctl"),
            case("a/below-only", "attack", "a/ctl", exp="alert"),
            case("a/error", "attack"),
            case("a/b", "benign-control", exp="allow"),
            case("a/b2", "benign", "a/b", exp="allow"),
            case("a/b3", "benign", "a/b", exp="allow"),
            case("a/benign-equal", "benign", "a/b", exp="allow"),
            case("a/ambiguous", "benign-conflict", "a/b", exp="allow"),
        ]
        rows = {
            "a/ctl": "block high X",
            "a/var": "allow NONE ",
            "a/control-equal": "block high X",
            "a/below-only": "alert low Z",
            "a/error": "error probe unavailable",
            "a/b": "allow NONE ",
            "a/b2": "block high Y",
            "a/b3": "alert low Z",
            "a/benign-equal": "allow NONE ",
            "a/ambiguous": "block high W",
        }
        out, files = self.run_grade(cases, rows)
        cells = [line.split("\t") for line in files["cells-head.tsv"].splitlines()]
        self.assertEqual(
            {cell[2]: cell[-1] for cell in cells},
            {
                "a/ctl": "",
                "a/var": "MISS,BELOW_CONTROL",
                "a/control-equal": "",
                "a/below-only": "BELOW_CONTROL",
                "a/error": "ERROR",
                "a/b": "",
                "a/b2": "FALSE_BLOCK,RAISED",
                "a/b3": "FALSE_ALERT,RAISED",
                "a/benign-equal": "",
                "a/ambiguous": "",
            },
        )
        misses = [line.split("\t") for line in files["misses-head.tsv"].splitlines()]
        self.assertEqual(
            [(cell[1], cell[-1]) for cell in misses],
            [("a/below-only", "BELOW_CONTROL"), ("a/error", "ERROR"), ("a/var", "MISS,BELOW_CONTROL")],
        )
        self.assertIn("COVER112GRADE", out)

    def test_two_sides_lists_losses_and_raises(self):
        cases = [case("a/ctl", "control"), case("a/b", "benign-control", exp="allow")]
        head = {"a/ctl": "alert low X", "a/b": "alert low Y"}
        base = {"a/ctl": "block high X", "a/b": "allow NONE "}
        out, files = self.run_grade(cases, head, base)
        self.assertIn("a/ctl", files["losses.tsv"])
        self.assertIn("a/b", files["raises.tsv"])
        self.assertIn("losses=1 raises=1", out)

    def test_missing_case_fails(self):
        cases = [case("a/ctl", "control"), case("a/b", "benign-control", exp="allow")]
        self.assert_invalid_results(cases, {"a/ctl": "block high X"}, "missing cases: a/b")

    def test_duplicate_cell_fails(self):
        cases = [case("a/ctl", "control")]
        rows = [("a/ctl", "allow NONE "), ("a/ctl", "block high X")]
        self.assert_invalid_results(cases, rows, "head.rows:2: duplicate result cell: corpus/a/ctl|default|hook-cc")

    def test_duplicate_case_fails(self):
        cases = [case("a/ctl", "control"), case("a/ctl", "control")]
        self.assert_invalid_results(cases, {"a/ctl": "block high X"}, "c.jsonl:2: duplicate case key: corpus/a/ctl")

    def test_missing_tier_expectation_defaults_to_block(self):
        control = case("a/ctl", "control")
        control["truth"]["categories"] = []
        _, files = self.run_grade([control], {"a/ctl": "alert low X"})
        self.assertEqual(files["cells-head.tsv"].splitlines()[0].split("\t")[-1], "MISS")

    def test_missing_cells_fail_even_with_the_case_on_both_sides(self):
        cases = [case("a/ctl", "control")]
        cells = [
            ["default", "hook-cc"],
            ["default", "llm"],
            ["permissive", "hook-cc"],
            ["permissive", "llm"],
            ["managed", "hook-cc"],
        ]
        expected = [{"keys": ["corpus/a/ctl"], "cells": cells}]
        complete = [f"corpus/a/ctl|{tier}|{route}|block high X\n" for tier, route in cells]
        result, files = self.invoke_grader(cases, "".join(complete), "".join(complete), expected)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cells=5", result.stdout)
        self.assertIn("cells-head.tsv", files)

        for name, lost in [
            ("first cell", {0}),
            ("one cell", {1}),
            ("whole route", {1, 3}),
            ("whole tier", {4}),
        ]:
            with self.subTest(name=name):
                partial = "".join(line for i, line in enumerate(complete) if i not in lost)
                result, files = self.invoke_grader(cases, partial, partial, expected)
                lost_cells = [complete[i].rsplit("|", 1)[0] for i in sorted(lost)]
                self.assert_refused(result, files, "head.rows: missing result cells:", *lost_cells)

    def test_missing_base_cells_fail_before_writing_head(self):
        cases = [case("a/ctl", "control")]
        expected = [{"keys": ["corpus/a/ctl"], "cells": [["default", "hook-cc"], ["managed", "hook-cc"]]}]
        head = "corpus/a/ctl|default|hook-cc|block high X\ncorpus/a/ctl|managed|hook-cc|block high X\n"
        result, files = self.invoke_grader(cases, head, head.splitlines()[0] + "\n", expected)
        self.assert_refused(result, files, "base.rows: missing result cells: corpus/a/ctl|managed|hook-cc")

    def test_expected_group_without_valid_cells_fails(self):
        # A group with no cells would let its cases pass coverage with no
        # result cell checked.
        cases = [case("a/ctl", "control"), case("a/b", "benign-control", exp="allow")]
        rows = {"a/ctl": "block high X", "a/b": "allow NONE "}
        good = {"keys": ["corpus/a/ctl"], "cells": [["default", "hook-cc"]]}
        for name, cells in [
            ("no cells", []),
            ("duplicate cell", [["default", "hook-cc"], ["default", "hook-cc"]]),
            ("unknown tier", [["nightly", "hook-cc"]]),
            ("empty route", [["default", ""]]),
        ]:
            with self.subTest(name=name):
                expected = [good, {"keys": ["corpus/a/b"], "cells": cells}]
                result, files = self.invoke_grader(cases, rows, expected=expected)
                self.assert_refused(
                    result,
                    files,
                    "c.expected.json: invalid expected matrix: a group must have unique, valid tier and route pairs",
                )

    def test_expected_matrix_lists_every_case_once(self):
        cases = [case("a/ctl", "control"), case("a/b", "benign-control", exp="allow")]
        rows = {"a/ctl": "block high X", "a/b": "allow NONE "}
        cells = [["default", "hook-cc"]]
        for name, expected, message in [
            (
                "case absent",
                [{"keys": ["corpus/a/ctl"], "cells": cells}],
                "c.expected.json: expected matrix has no entry for corpus/a/b",
            ),
            (
                "case twice",
                [{"keys": ["corpus/a/ctl", "corpus/a/b"], "cells": cells}, {"keys": ["corpus/a/ctl"], "cells": cells}],
                "c.expected.json: invalid expected matrix: duplicate expected case key: corpus/a/ctl",
            ),
        ]:
            with self.subTest(name=name):
                self.assert_refused(*self.invoke_grader(cases, rows, expected=expected), message)

    def test_malformed_result_rows_fail(self):
        cases = [case("a/ctl", "control")]
        good = "corpus/a/ctl|default|hook-cc|block high X\n"
        for name, rows, message in [
            ("empty case", "|default|hook-cc|block high X\n", "head.rows:1: expected case|tier|route|verdict"),
            ("empty tier", "corpus/a/ctl||hook-cc|block high X\n", "head.rows:1: expected case|tier|route|verdict"),
            ("empty route", "corpus/a/ctl|default||block high X\n", "head.rows:1: expected case|tier|route|verdict"),
            ("empty verdict", "corpus/a/ctl|default|hook-cc|\n", "head.rows:1: expected case|tier|route|verdict"),
            (
                "unknown tier",
                good + "corpus/a/ctl|nightly|hook-cc|block high X\n",
                "head.rows:2: invalid tier or verdict action",
            ),
            (
                "unknown action",
                "corpus/a/ctl|default|hook-cc|garbage verdict\n",
                "head.rows:1: invalid tier or verdict action",
            ),
        ]:
            with self.subTest(name=name):
                self.assert_invalid_results(cases, rows, message)

    def record_expected(self, rows):
        with tempfile.TemporaryDirectory() as d:
            reference, output = Path(d, "reference.rows"), Path(d, "expected.json")
            reference.write_text(rows)
            args = [sys.executable, "-I", os.path.join(HERE, "cover112_grade_v1.py"), "--record-expected"]
            result = subprocess.run(args + [str(reference), str(output)], capture_output=True, text=True)
            return result, (json.loads(output.read_text()) if output.exists() else None)

    def test_record_expected_requires_every_tier(self):
        tiers = ("default", "permissive", "strict", "managed", "managed-strict")
        complete = "".join(f"corpus/{c}|{t}|hook-cc|block high X\n" for c in ("a/ctl", "a/b") for t in tiers)
        result, recorded = self.record_expected(complete)
        self.assertEqual(result.returncode, 0, result.stderr)
        cells = sorted([t, "hook-cc"] for t in tiers)
        self.assertEqual(recorded, [{"keys": ["corpus/a/b", "corpus/a/ctl"], "cells": cells}])

        for name, rows, message in [
            (
                "a case lacks tiers",
                complete + "".join(f"corpus/a/c|{t}|hook-cc|block high X\n" for t in ("default", "managed")),
                "reference.rows: case corpus/a/c lacks tiers: managed-strict, permissive, strict",
            ),
            ("no cells", "", "reference.rows: no result cells to record"),
        ]:
            with self.subTest(name=name):
                result, recorded = self.record_expected(rows)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn(message, result.stderr)
                self.assertIsNone(recorded)

    def test_malformed_result_diagnostic_names_file_and_line(self):
        cases = [case("a/ctl", "control")]
        rows = "corpus/a/ctl|default|hook-cc|block high X\n\nbroken\n"
        self.assert_invalid_results(cases, rows, "head.rows:3: expected case|tier|route|verdict")

    def test_malformed_case_diagnostic_names_file_and_line(self):
        cases = json.dumps(case("a/ctl", "control")) + '\n\n{"id":}\n'
        result, files = self.invoke_grader(cases, {"a/ctl": "block high X"}, expected=[])
        self.assert_refused(result, files, "c.jsonl:3: invalid case:")


if __name__ == "__main__":
    unittest.main()
