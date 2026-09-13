"""
agents/base.py — Agent Abstract Base Class
"""
from __future__ import annotations
import abc
from typing import Any, Dict, List, Optional


class Agent(abc.ABC):
    """
    Abstract agent. Both attacker and defender inherit from this.
    Agents observe events and produce actions.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self._history: List[Dict] = []

    def observe(self, event: Dict[str, Any]) -> None:
        """Called after every command execution to update internal state."""
        self._history.append(event)
        self._on_observe(event)

    @abc.abstractmethod
    def _on_observe(self, event: Dict[str, Any]) -> None:
        """Subclasses implement observation logic here."""
        ...

    @abc.abstractmethod
    def act(self, state: Dict[str, Any]) -> Any:
        """Produce the next action given the current observable state."""
        ...

    def reset(self) -> None:
        """Reset for a new episode."""
        self._history.clear()

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"
