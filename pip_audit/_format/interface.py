"""
Interfaces for formatting vulnerability results into a string representation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

import pip_audit._fix as fix
import pip_audit._service as service

if TYPE_CHECKING:
    from pip_audit._plan.planner import PlanResult


def vuln_id_url(vuln_id: str) -> str:
    """Return the OSV URL for a vulnerability ID."""
    return f"https://osv.dev/vulnerability/{vuln_id}"


def pypi_url(name: str) -> str:
    """Return the PyPI URL for a package."""
    return f"https://pypi.org/project/{name}/"


class VulnerabilityFormat(ABC):
    """
    Represents an abstract string representation for vulnerability results.
    """

    @property
    @abstractmethod
    def is_manifest(self) -> bool:  # pragma: no cover
        """
        Is this format a "manifest" format, i.e. one that prints a summary
        of all results?

        Manifest formats are always rendered emitted unconditionally, even
        if the audit results contain nothing out of the ordinary
        (no vulnerabilities, skips, or fixes).
        """
        raise NotImplementedError

    @abstractmethod
    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
        plan: PlanResult | None = None,
    ) -> str:  # pragma: no cover
        """
        Convert a mapping of dependencies to vulnerabilities into a string.

        `plan` carries the offline joint-fix planning state when joint
        planning is enabled; it is `None` in the default per-package flow.
        """
        raise NotImplementedError
