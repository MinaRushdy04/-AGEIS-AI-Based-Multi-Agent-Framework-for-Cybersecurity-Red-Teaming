"""XBOW benchmark adapter for AEGIS.

Lets AEGIS run its own orchestrated pipeline against an XBOW validation
benchmark challenge. See ``run_xbow`` for the entry point and ``xbow`` for the
provisioning / flag-evaluation helpers.
"""

from graduation_project.benchmark import xbow

__all__ = ["xbow"]
