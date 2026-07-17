#!/usr/bin/env python3

"""
A Control is the atomic unit of durci; each control holds exactly one security requirement and can;
1) audit `check` , apply `remediate` 2) holds elements for a human-readable report of an audit implementing CIS/ANSSI recommandations 3) warn about operational consequences of the application of a control.

The control never talk to the OS target directly, but through an `ExecutionContext` so the same control runs unchanged
wether the target is local or reached via SSH.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

# ExecutionContext only needed for type hints, (check to avoid runtime import cycle)
if TYPE_CHECKING:
    from durci.core.context import ExecutionContext


@dataclass
class Status(str, Enum):
    """ the outcomes of a control; the state of specific control after check """
    PASS = "pass"             # requirement already satisfied
    FAIL = "fail"             # requirement not satisfied remediation is applicable
    ERROR = "error"           # the control itself could not run maybe missing params!
    SKIPPED = "skipped"       # choosed not to run this control
    NOT_APPLICABLE = "n/a"    # control doesn't apply to this target


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Result:
    """ What a check on a control returns: Result = Status + human readable explaination """
    status: Status
    detail: str = ""

    @property
    def failed(self) -> bool:
        return self.status is Status.FAIL

@dataclass
class Change:
    """ What a remediate on a control returns: changes that it did or if dry-run that it would do """
    description: str
    applyed: bool = False                                                # False in Dry-run
    diff: str = ""                                                       # if any files have been edited
    backups: list[str] = field(default_factory=list)                     # paths of the backed-up files
    note: str = ""

