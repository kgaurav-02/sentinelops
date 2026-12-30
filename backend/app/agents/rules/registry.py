"""Rule registry for the SentinelOps static scanner."""

from __future__ import annotations

from app.agents.rules.base import ScannerRule
from app.agents.rules.command_injection import (
    CommandInjectionDynamicStringRule,
    CommandInjectionShellRule,
)
from app.agents.rules.hardcoded_secret import HardcodedSecretRule
from app.agents.rules.path_traversal import PathTraversalRule
from app.agents.rules.sql_injection import SqlInjectionRule
from app.agents.rules.unsafe_eval_exec import UnsafeEvalExecRule


def get_default_rules() -> list[ScannerRule]:
    """Return the default ordered set of deterministic scanner rules."""

    return [
        CommandInjectionShellRule(),
        CommandInjectionDynamicStringRule(),
        SqlInjectionRule(),
        PathTraversalRule(),
        UnsafeEvalExecRule(),
        HardcodedSecretRule(),
    ]
