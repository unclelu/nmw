"""Built-in policy name definitions (single source of truth).

The two built-in egress policies own their name literals here; every
other module references DIRECT_POLICY / REJECT_POLICY / BUILTIN_POLICIES
from this module.  domain.constants re-exports the names so existing
import paths keep working unchanged.
"""

DIRECT_POLICY = "DIRECT"
REJECT_POLICY = "REJECT"
BUILTIN_POLICIES = frozenset({DIRECT_POLICY, REJECT_POLICY})

__all__ = ["BUILTIN_POLICIES", "DIRECT_POLICY", "REJECT_POLICY"]
