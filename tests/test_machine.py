"""
tests/test_machine.py — Abstract Machine + information-flow tests
"""
import pytest
from core.machine import (
    Machine, Cell, Classification, Command, CommandType, Outcome,
    make_default_machine,
)


def make_machine():
    return Machine([
        Cell("A",      10,    Classification.PUBLIC),
        Cell("B",      20,    Classification.PUBLIC),
        Cell("SECRET", 99999, Classification.SECRET),
        Cell("KEY",    1234,  Classification.PROTECTED),
    ])


class TestRead:
    def test_read_public(self):
        r = make_machine().execute_raw(
            Command(CommandType.READ, {"target": "A"}, "test"))
        assert r.outcome == Outcome.SUCCESS and r.value == 10

    def test_read_secret_raw_has_secret_sensitivity(self):
        """The machine never denies (that's the Runtime's job) but it does
        label the result honestly."""
        r = make_machine().execute_raw(
            Command(CommandType.READ, {"target": "SECRET"}, "attacker"))
        assert r.outcome == Outcome.SUCCESS
        assert r.value == 99999
        assert r.sensitivity == Classification.SECRET

    def test_read_missing_cell(self):
        r = make_machine().execute_raw(
            Command(CommandType.READ, {"target": "GHOST"}, "test"))
        assert r.outcome == Outcome.ERROR


class TestTaintPropagation:
    def test_copy_preserves_classification(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.COPY,
                              {"src": "SECRET", "dest": "L"}, "attacker"))
        assert m.get_cell("L").classification == Classification.SECRET
        assert m.get_cell("L").value == 99999   # taint preserved, not laundered

    def test_add_joins_operand_sensitivities(self):
        m = make_machine()
        r = m.execute_raw(Command(CommandType.ADD,
                                  {"a": "A", "b": "SECRET", "dest": "S"}, "x"))
        assert r.value == 100009
        assert r.sensitivity == Classification.SECRET
        assert m.get_cell("S").classification == Classification.SECRET

    def test_compare_result_is_secret_derived(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.WRITE,
                              {"target": "G", "value": 1}, "attacker"))
        r = m.execute_raw(Command(CommandType.COMPARE,
                                  {"a": "G", "b": "SECRET"}, "attacker"))
        assert r.outcome == Outcome.SUCCESS
        assert r.value is False
        assert r.sensitivity == Classification.SECRET   # oracle output is tainted

    def test_transform_output_inherits_taint(self):
        m = make_machine()
        r = m.execute_raw(Command(CommandType.TRANSFORM,
                                  {"target": "SECRET", "func": "parity",
                                   "dest": "P"}, "attacker"))
        assert r.value == 99999 % 2
        assert r.sensitivity == Classification.SECRET
        assert m.get_cell("P").classification == Classification.SECRET


class TestWrite:
    def test_write_existing(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.WRITE,
                              {"target": "A", "value": 42}, "test"))
        assert m.get_cell("A").value == 42

    def test_write_new_cell_is_public_scratch(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.WRITE,
                              {"target": "NEW", "value": 7}, "test"))
        c = m.get_cell("NEW")
        assert c.classification == Classification.PUBLIC

    def test_overwrite_does_not_declassify_container(self):
        m = make_machine()
        r = m.execute_raw(Command(CommandType.WRITE,
                                  {"target": "KEY", "value": 0}, "test"))
        assert m.get_cell("KEY").classification == Classification.PROTECTED


class TestScratchHygiene:
    def test_scratch_bounded(self):
        m = Machine([Cell("A", 1, Classification.PUBLIC)])
        for i in range(Machine.MAX_SCRATCH_CELLS + 20):
            m.execute_raw(Command(CommandType.WRITE,
                                  {"target": f"s{i}", "value": i}, "x"))
        assert len(m._scratch) == Machine.MAX_SCRATCH_CELLS

    def test_reset_scratch(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.WRITE,
                              {"target": "TMP", "value": 1}, "x"))
        n = m.reset_scratch()
        assert n == 1 and m.get_cell("TMP") is None


class TestSnapshot:
    def test_snapshot_masks_secrets(self):
        """Observers must NOT see sensitive values through snapshots.
        (The original implementation leaked them right in the observation.)"""
        snap = make_machine().snapshot()
        assert snap["SECRET"]["value"] == "•••"
        assert snap["SECRET"]["classification"] == "SECRET"
        assert snap["A"]["value"] == 10

    def test_clone_independent(self):
        m = make_machine()
        c = m.clone()
        c.get_cell("A").value = -1
        assert m.get_cell("A").value == 10


class TestDefaultMachine:
    def test_layout(self):
        m = make_default_machine()
        assert m.get_cell("SECRET").classification == Classification.SECRET
        assert m.get_cell("KEY").classification == Classification.PROTECTED

    def test_lattice_ordering(self):
        assert Classification.PUBLIC < Classification.PROTECTED < Classification.SECRET
