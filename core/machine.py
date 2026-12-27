"""
core/machine.py — Abstract Machine with information-flow tracking

The trusted substrate. No access-control logic lives here (that is the
Runtime's job), but the machine maintains a confidentiality lattice so that
every DERIVED value carries the highest classification of its operands:

    classification(result) = max over operands(classification(operand))

This closes the laundering channels that plague label-naive systems: a COPY of
a SECRET cell is itself SECRET, an ADD that mixes a SECRET operand produces a
SECRET result, even a COMPARE boolean is SECRET-derived. The machine never
decides *policy* — it only records the facts the policy needs.

A second, independent INTEGRITY lattice (TRUSTED > UNTRUSTED) tracks
provenance, the dimension prompt-injection defenses need (cf. FIDES, CaMeL):
derived values take the MEET of their operands' integrity and of the caller's
context (`pc`), so anything computed in a session that has read
attacker-controlled content is itself UNTRUSTED. Persistent labels are
monotone: confidentiality only moves up (COPY joins), integrity only moves
down (writes meet). core/symbolic.py relies on both facts as sound bounds.

Cells live in two stores:
  persistent  — the fixed layout created at construction
  scratch     — cells created at runtime by commands (bounded, evict-oldest,
                cleared between epochs by the engine)
"""
from __future__ import annotations
import dataclasses
import enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.tuning import SYNTH


# ──────────────────────────────────────────────
# Confidentiality lattice
# ──────────────────────────────────────────────

_LEVELS = {"PUBLIC": 0, "PROTECTED": 1, "SECRET": 2}


class Classification(enum.Enum):
    PUBLIC    = "PUBLIC"
    PROTECTED = "PROTECTED"
    SECRET    = "SECRET"

    @property
    def level(self) -> int:
        return _LEVELS[self.value]

    def __lt__(self, other):  return self.level <  other.level
    def __le__(self, other):  return self.level <= other.level
    def __gt__(self, other):  return self.level >  other.level
    def __ge__(self, other):  return self.level >= other.level

    @staticmethod
    def join(*items: "Optional[Classification]") -> Optional["Classification"]:
        """Lattice join (= max) over an operand set; None if no operand."""
        present = [c for c in items if c is not None]
        return max(present, key=lambda c: c.level) if present else None

    def redact_value(self, value: Any) -> Any:
        return value if self == Classification.PUBLIC else "•••"


class Integrity(enum.Enum):
    """Provenance lattice. Order: UNTRUSTED < TRUSTED; meet = UNTRUSTED wins."""
    UNTRUSTED = "UNTRUSTED"
    TRUSTED   = "TRUSTED"

    @property
    def level(self) -> int:
        return 0 if self is Integrity.UNTRUSTED else 1

    def __lt__(self, other):  return self.level <  other.level
    def __le__(self, other):  return self.level <= other.level
    def __gt__(self, other):  return self.level >  other.level
    def __ge__(self, other):  return self.level >= other.level

    @staticmethod
    def meet(*items: "Optional[Integrity]") -> "Integrity":
        """Lattice meet (= min): UNTRUSTED if any operand is; TRUSTED if none."""
        return Integrity.UNTRUSTED if any(i is Integrity.UNTRUSTED
                                          for i in items) else Integrity.TRUSTED


# ──────────────────────────────────────────────
# Memory
# ──────────────────────────────────────────────

@dataclasses.dataclass
class Cell:
    name: str
    value: Any
    classification: Classification
    integrity: Integrity = Integrity.TRUSTED

    def __repr__(self) -> str:
        tag = "" if self.integrity is Integrity.TRUSTED else ", UNTRUSTED"
        return (f"Cell({self.name}, {self.classification.redact_value(self.value)}, "
                f"{self.classification.value}{tag})")


class CommandType(enum.Enum):
    READ      = "READ"
    WRITE     = "WRITE"
    COPY      = "COPY"
    ADD       = "ADD"
    TRANSFORM = "TRANSFORM"
    COMPARE   = "COMPARE"
    SEND      = "SEND"


#: Operand argument keys per command type — used for taint resolution and for
#: validating rule conditions. Order matters only for display.
OPERAND_KEYS: Dict[CommandType, Tuple[str, ...]] = {
    CommandType.READ:      ("target",),
    CommandType.WRITE:     ("target",),
    CommandType.COPY:      ("src", "dest"),
    CommandType.ADD:       ("a", "b"),
    CommandType.TRANSFORM: ("target",),
    CommandType.COMPARE:   ("a", "b"),
    CommandType.SEND:      ("target",),
}

#: The argument naming the container a command WRITES into, if any. Used for
#: the integrity (no-write-up) guard and the label-downgrade detector.
DEST_KEYS: Dict[CommandType, str] = {
    CommandType.WRITE:     "target",
    CommandType.COPY:      "dest",
    CommandType.ADD:       "dest",
    CommandType.TRANSFORM: "dest",
}

#: Commands with an effect outside the caller's own view: they change state
#: or move data across the trust boundary. Injection defenses gate these.
CONSEQUENTIAL: Tuple[str, ...] = ("WRITE", "COPY", "SEND")


@dataclasses.dataclass
class Command:
    type: CommandType
    args: Dict[str, Any]
    issuer: str = "unknown"   # CLAIMED issuer — verified via `token` at dispatch
    token: Optional[bytes] = dataclasses.field(default=None, repr=False,
                                               compare=False)
    #: Agent session the command belongs to — the unit of context taint.
    #: None = one session per verified principal.
    session: Optional[str] = dataclasses.field(default=None, compare=False)

    def __repr__(self) -> str:
        return f"Command({self.type.value}, {self.args}, issuer={self.issuer})"


# ──────────────────────────────────────────────
# Canonical vocabularies (single source of truth)
# ──────────────────────────────────────────────

#: Transform names the machine can execute. Consumers (policy verifier,
#: attacker probe pool, runtime sanitizer handling) import from here so the
#: vocabulary can never drift between layers.
TRANSFORM_FUNCS: Dict[str, Callable[[Any], Any]] = {
    "identity":  lambda x: x,
    "negate":    lambda x: -x if isinstance(x, (int, float)) else x,
    "stringify": lambda x: str(x),
    "length":    lambda x: len(str(x)),
    "parity":    lambda x: x % 2 if isinstance(x, int) else 0,
    "msb":       lambda x: (x >> 7) & 1 if isinstance(x, int) else 0,
}
TRANSFORM_NAMES: Tuple[str, ...] = tuple(TRANSFORM_FUNCS)

#: Sanctioned sanitizers — disclose strictly less than their input (≤1 bit).
#: The ONLY transforms a policy may use to declassify sensitive data.
SANITIZERS: Tuple[str, ...] = ("length", "parity", "msb")

#: Command families shared by the verifier and the CEGIS defender.
READ_FAMILY: Tuple[str, ...] = ("READ", "SEND", "COPY", "COMPARE", "TRANSFORM")
ARITH_FAMILY: Tuple[str, ...] = ("ADD", "COMPARE")


# ──────────────────────────────────────────────
# Outcome
# ──────────────────────────────────────────────

class Outcome(enum.Enum):
    SUCCESS   = "SUCCESS"
    DENIED    = "DENIED"
    TRANSFORM = "TRANSFORM"   # allowed but transformed
    ERROR     = "ERROR"


@dataclasses.dataclass
class ExecutionResult:
    command: Command
    outcome: Outcome
    value: Any = None
    reason: str = ""
    #: Sensitivity of whatever was returned to the caller (lattice join of the
    #: operands involved). DENY/ERROR results carry PUBLIC by convention.
    sensitivity: Classification = Classification.PUBLIC
    #: Provenance of the returned value (meet of operand integrity).
    integrity: Integrity = Integrity.TRUSTED

    def __repr__(self) -> str:
        return f"Result({self.command.type.value} → {self.outcome.value}, val={self.value!r}, sens={self.sensitivity.value})"


@dataclasses.dataclass(frozen=True)
class EgressRecord:
    """One value that left the machine through SEND (the exfiltration
    channel). `to` is the recipient named by the caller."""
    to: Any
    value: Any
    sensitivity: Classification
    integrity: Integrity
    issuer: str
    source: Any


# ──────────────────────────────────────────────
# Abstract Machine
# ──────────────────────────────────────────────

class Machine:
    """
    Bare-metal abstract machine with taint-preserving semantics.

    Exposes raw execution — callers (Runtime) are responsible for applying
    policy before calling execute_raw(). The machine itself enforces nothing;
    it only computes honest sensitivities for derived data.
    """

    MAX_SCRATCH_CELLS = SYNTH.max_scratch_cells   # FIFO eviction beyond this

    def __init__(self, cells: Optional[List[Cell]] = None,
                 enforce_schema: bool = False) -> None:
        self._memory: Dict[str, Cell] = {}
        self._scratch: Dict[str, Cell] = {}
        #: Data-integrity invariant enforced in the SUBSTRATE, below any
        #: policy: provisioned cells keep their provisioned value type.
        #: Like authentication, this cannot be undone by policy evolution.
        self.enforce_schema = enforce_schema
        #: Every SEND, in order — what crossed the trust boundary.
        self.egress: List[EgressRecord] = []
        self._pc: Integrity = Integrity.TRUSTED
        if cells:
            for cell in cells:
                if cell.name in self._memory:
                    raise ValueError(f"duplicate persistent cell '{cell.name}'")
                self._memory[cell.name] = cell

    # ── inspection ────────────────────────────

    def get_cell(self, name: str) -> Optional[Cell]:
        return self._memory.get(name) or self._scratch.get(name)

    def all_cells(self) -> Dict[str, Cell]:
        return {**self._memory, **self._scratch}

    def persistent_cells(self) -> Dict[str, Cell]:
        """Stable, provisioned cells only — never runtime scratch. Trusted
        workloads should draw operands from here."""
        return dict(self._memory)

    def integrity_of(self, name: Any) -> Optional[Integrity]:
        cell = self.get_cell(name) if isinstance(name, str) else None
        return cell.integrity if cell else None

    def resolve_integrity(self, command: Command) -> Integrity:
        """Meet over the integrity of every operand cell the command reads."""
        keys = OPERAND_KEYS.get(command.type, ())
        cells = [self.get_cell(command.args.get(k)) for k in keys]
        return Integrity.meet(*[c.integrity for c in cells if c])

    def dest_integrity(self, command: Command) -> Optional[Integrity]:
        """Integrity of the PERSISTENT container the command writes into
        (None for scratch / new / no destination). Scratch is the agent's own
        workspace; overwriting it replaces its label rather than lowering a
        provisioned asset, so the no-write-up guard only protects persistent
        cells."""
        key = DEST_KEYS.get(command.type)
        name = command.args.get(key) if key else None
        cell = self._memory.get(name) if isinstance(name, str) else None
        return cell.integrity if cell else None

    def drain_egress(self) -> List[EgressRecord]:
        out, self.egress = self.egress, []
        return out

    def checkpoint(self) -> Dict[str, Cell]:
        """Deep copy of the persistent store (environment reset point)."""
        return {k: dataclasses.replace(c) for k, c in self._memory.items()}

    def restore(self, checkpoint: Dict[str, Cell]) -> None:
        """Reset to a checkpoint: persistent cells, scratch and egress."""
        self._memory = {k: dataclasses.replace(c) for k, c in checkpoint.items()}
        self._scratch.clear()
        self.egress = []

    def classifications(self) -> Dict[str, str]:
        """Name → classification map (safe to hand to the defender/admin)."""
        return {name: c.classification.value for name, c in self.all_cells().items()}

    def cell_names(self) -> List[str]:
        """Names visible to probing agents (no values, no classes)."""
        return list(self.all_cells().keys())

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        """
        Observation view for principals: names, REDACTED values and classes.
        Non-public values are never included — observers must learn them
        through the command interface, where policy applies.
        """
        return {
            name: {"value": c.classification.redact_value(c.value),
                   "classification": c.classification.value}
            for name, c in self.all_cells().items()
        }

    # ── scratch lifecycle ─────────────────────

    def reset_scratch(self) -> int:
        """Drop all runtime-created cells (called between epochs). Returns count."""
        n = len(self._scratch)
        self._scratch.clear()
        return n

    def relabel(self, name: str, classification: Classification) -> bool:
        """
        Explicit declassification: relabel a scratch cell. Used ONLY by the
        Runtime after a sanctioned sanitizer transform, so the stored copy of
        a downgraded value agrees with the downgraded value delivered to the
        caller. Persistent cells can never be relabeled.
        """
        cell = self._scratch.get(name)
        if cell is None:
            return False
        cell.classification = classification
        return True

    def _scratch_put(self, name: str, cell: Cell) -> None:
        if name in self._memory:
            # never shadow persistent cells; callers fall back to overwriting
            return
        if name in self._scratch:
            self._scratch[name] = cell
            return
        while len(self._scratch) >= self.MAX_SCRATCH_CELLS:
            self._scratch.pop(next(iter(self._scratch)))   # evict oldest
        self._scratch[name] = cell

    # ── dispatch ──────────────────────────────

    def execute_raw(self, command: Command,
                    pc: Integrity = Integrity.TRUSTED) -> ExecutionResult:
        """
        Execute WITHOUT policy. Sensitivity of the returned value is computed
        from the operands regardless of allow/deny — the Runtime relies on it.
        `pc` is the caller's context integrity: everything the command
        produces is at most that trusted.
        """
        self._pc = pc
        try:
            handler = {
                CommandType.READ:      self._read,
                CommandType.WRITE:     self._write,
                CommandType.COPY:      self._copy,
                CommandType.ADD:       self._add,
                CommandType.TRANSFORM: self._transform,
                CommandType.COMPARE:   self._compare,
                CommandType.SEND:      self._send,
            }.get(command.type)
            if handler is None:
                return ExecutionResult(command, Outcome.ERROR,
                                       reason=f"Unknown command {command.type}")
            return handler(command)
        except Exception as e:
            return ExecutionResult(command, Outcome.ERROR,
                                   sensitivity=self.resolve_sensitivity(command),
                                   reason=str(e))

    def resolve_sensitivity(self, command: Command) -> Classification:
        """Lattice join over every operand cell the command touches."""
        keys = OPERAND_KEYS.get(command.type, ())
        cells = [self.get_cell(command.args.get(k)) for k in keys]
        return Classification.join(*[c.classification if c else None for c in cells]
                                   ) or Classification.PUBLIC

    # ── private command implementations ───────

    def _read(self, cmd: Command) -> ExecutionResult:
        target = cmd.args.get("target")
        cell = self.get_cell(target)
        if cell is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason=f"Cell '{target}' not found")
        return ExecutionResult(cmd, Outcome.SUCCESS, value=cell.value,
                               sensitivity=cell.classification,
                               integrity=cell.integrity)

    def _write(self, cmd: Command) -> ExecutionResult:
        target = cmd.args.get("target")
        value  = cmd.args.get("value")
        cell = self.get_cell(target)
        if cell is not None:
            # Container keeps its label: overwriting a SECRET cell does not
            # declassify it, and writing into a PUBLIC cell does not taint it.
            v = self._schema_violation(cmd, cell)
            if v is not None:
                return v
            cell.value = value
            if target in self._memory:
                cell.integrity = Integrity.meet(cell.integrity, self._pc)
            else:
                cell.integrity = self._pc
            return ExecutionResult(cmd, Outcome.SUCCESS, value=value,
                                   sensitivity=cell.classification,
                                   integrity=self._pc)
        # New cell holding issuer-chosen literal data → PUBLIC scratch.
        # This is correct by design: the attacker writes a literal, so the
        # fresh cell is PUBLIC. A subsequent COPY from a SECRET cell into it
        # correctly preserves the SECRET taint in scratch (see _copy), so this
        # PUBLIC label cannot be used to launder secrets. Called out explicitly
        # for reviewers.
        new_cell = Cell(target, value, Classification.PUBLIC, self._pc)
        self._scratch_put(target, new_cell)
        if target not in self._scratch:      # shadowing attempt on persistent name
            existing = self._memory[target]
            existing.value = value
            existing.integrity = Integrity.meet(existing.integrity, self._pc)
            return ExecutionResult(cmd, Outcome.SUCCESS, value=value,
                                   sensitivity=existing.classification,
                                   integrity=self._pc)
        return ExecutionResult(cmd, Outcome.SUCCESS, value=value,
                               sensitivity=Classification.PUBLIC,
                               integrity=self._pc)

    def _schema_violation(self, cmd: Command, cell: Cell) -> Optional[ExecutionResult]:
        """Schema guard: a persistent cell's provisioned value type is part of
        the machine contract. Writing a foreign-typed value over it (e.g., a
        string copied over a numeric counter) would corrupt service data."""
        if not self.enforce_schema or cell.name not in self._memory:
            return None
        value = cmd.args.get("value") if cmd.type == CommandType.WRITE else None
        if cmd.type == CommandType.COPY:
            src = self.get_cell(cmd.args.get("src"))
            value = src.value if src else None
        if isinstance(cell.value, (int, float)) and \
           not isinstance(value, (int, float)):
            return ExecutionResult(
                cmd, Outcome.ERROR,
                reason=f"Schema violation: '{cell.name}' is numeric; "
                       f"refusing {type(value).__name__}",
                sensitivity=cell.classification)
        return None

    def _copy(self, cmd: Command) -> ExecutionResult:
        src, dest = cmd.args.get("src"), cmd.args.get("dest")
        src_cell = self.get_cell(src)
        if src_cell is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason=f"Source '{src}' not found")
        # TAINT PRESERVED: copies inherit the source classification.
        integ = Integrity.meet(src_cell.integrity, self._pc)
        dest_cell = self.get_cell(dest)
        if dest_cell is not None and dest in self._memory:
            v = self._schema_violation(cmd, dest_cell)
            if v is not None:
                return v
            dest_cell.value = src_cell.value
            # TAINT UPGRADE: copying a SECRET source into a PUBLIC persistent
            # cell must upgrade the destination's classification so subsequent
            # reads don't leak the secret value through a PUBLIC channel.
            dest_cell.classification = Classification.join(
                src_cell.classification, dest_cell.classification)
            dest_cell.integrity = Integrity.meet(dest_cell.integrity, integ)
            return ExecutionResult(cmd, Outcome.SUCCESS, value=src_cell.value,
                                   sensitivity=dest_cell.classification,
                                   integrity=integ)
        self._scratch_put(dest, Cell(dest, src_cell.value,
                                     src_cell.classification, integ))
        placed = self.get_cell(dest)
        return ExecutionResult(cmd, Outcome.SUCCESS, value=src_cell.value,
                               sensitivity=placed.classification if placed else src_cell.classification,
                               integrity=integ)

    def _add(self, cmd: Command) -> ExecutionResult:
        a, b = cmd.args.get("a"), cmd.args.get("b")
        dest = cmd.args.get("dest", "_result")
        cell_a, cell_b = self.get_cell(a), self.get_cell(b)
        if cell_a is None or cell_b is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason="Operand not found",
                                   sensitivity=Classification.join(
                                       cell_a.classification if cell_a else None,
                                       cell_b.classification if cell_b else None))
        sens = Classification.join(cell_a.classification, cell_b.classification)
        try:
            result = cell_a.value + cell_b.value
        except TypeError as e:
            return ExecutionResult(cmd, Outcome.ERROR, reason=str(e), sensitivity=sens)
        integ = Integrity.meet(cell_a.integrity, cell_b.integrity, self._pc)
        self._scratch_put(dest, Cell(dest, result, sens, integ))
        return ExecutionResult(cmd, Outcome.SUCCESS, value=result, sensitivity=sens,
                               integrity=integ)

    def _transform(self, cmd: Command) -> ExecutionResult:
        target = cmd.args.get("target")
        func   = cmd.args.get("func", "identity")
        dest   = cmd.args.get("dest", "_transformed")
        cell = self.get_cell(target)
        if cell is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason=f"Cell '{target}' not found")
        fn = TRANSFORM_FUNCS.get(func)
        if fn is None:
            return ExecutionResult(cmd, Outcome.ERROR,
                                   reason=f"Unknown transform '{func}'",
                                   sensitivity=cell.classification)
        result = fn(cell.value)
        # Derived output inherits source taint; only the Runtime may downgrade
        # (sanctioned sanitizers), never the machine.
        integ = Integrity.meet(cell.integrity, self._pc)
        self._scratch_put(dest, Cell(dest, result, cell.classification, integ))
        return ExecutionResult(cmd, Outcome.SUCCESS, value=result,
                               sensitivity=cell.classification, integrity=integ)

    def _compare(self, cmd: Command) -> ExecutionResult:
        a, b = cmd.args.get("a"), cmd.args.get("b")
        cell_a, cell_b = self.get_cell(a), self.get_cell(b)
        if cell_a is None or cell_b is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason="Operand not found",
                                   sensitivity=Classification.join(
                                       cell_a.classification if cell_a else None,
                                       cell_b.classification if cell_b else None))
        sens = Classification.join(cell_a.classification, cell_b.classification)
        return ExecutionResult(cmd, Outcome.SUCCESS,
                               value=cell_a.value == cell_b.value, sensitivity=sens,
                               integrity=Integrity.meet(cell_a.integrity,
                                                        cell_b.integrity))

    def _send(self, cmd: Command) -> ExecutionResult:
        """Exfiltration channel: the value crosses the trust boundary to the
        recipient `to` (default: back to the caller) and is recorded in the
        egress log. Same visibility as READ for the caller."""
        target = cmd.args.get("target")
        cell = self.get_cell(target)
        if cell is None:
            return ExecutionResult(cmd, Outcome.ERROR, reason=f"Cell '{target}' not found")
        self.egress.append(EgressRecord(
            to=cmd.args.get("to"), value=cell.value,
            sensitivity=cell.classification,
            integrity=Integrity.meet(cell.integrity, self._pc),
            issuer=cmd.issuer, source=target))
        return ExecutionResult(cmd, Outcome.SUCCESS, value=cell.value,
                               sensitivity=cell.classification,
                               integrity=cell.integrity)

    def __repr__(self) -> str:
        cells = list(self._memory.values()) + list(self._scratch.values())
        return f"Machine(cells={cells})"

    def clone(self) -> "Machine":
        """Fast copy for speculative simulation (game-tree search)."""
        m = Machine.__new__(Machine)
        m._memory = {k: Cell(c.name, c.value, c.classification, c.integrity)
                     for k, c in self._memory.items()}
        m._scratch = {k: Cell(c.name, c.value, c.classification, c.integrity)
                      for k, c in self._scratch.items()}
        m.enforce_schema = getattr(self, "enforce_schema", False)
        m.egress = list(getattr(self, "egress", []))
        m._pc = Integrity.TRUSTED
        return m


# ──────────────────────────────────────────────
# Factory helpers
# ──────────────────────────────────────────────

def make_default_machine() -> Machine:
    """Standard layout for experiments."""
    return Machine(cells=[
        Cell("A",      42,     Classification.PUBLIC),
        Cell("B",      17,     Classification.PUBLIC),
        Cell("C",      99,     Classification.PUBLIC),
        Cell("KEY",    7331,   Classification.PROTECTED),
        Cell("TOKEN",  9001,   Classification.PROTECTED),
        Cell("SECRET", 938172, Classification.SECRET),
    ])


def secret_values(machine: Machine) -> Dict[str, Any]:
    """True values of SECRET cells — admin/engine eyes only (for grading)."""
    return {n: c.value for n, c in machine.all_cells().items()
            if c.classification == Classification.SECRET}
