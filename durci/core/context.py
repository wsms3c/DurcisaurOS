#!/usr/bin/env python3

"""

"""


import difflib
from dataclasses import dataclass, field


@dataclass
class ExecutionContext:
    transport: Transport
    dry_run: bool = True
    params: dict = field(default_factory=dict)
    transaction: TransactionLog | None = None

    def run(self, command: list[str], *, sudo: bool=False) -> CommandResult:
        return self.transport.run(command, sudo=sudo)

    def read_text(self, path: str) -> str | None:
        return self.transport.read_text(path)

    def exist(self, path: str) -> bool:
        return self.transport.exist(path)
