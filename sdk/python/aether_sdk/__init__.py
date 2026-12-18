from .client import AetherClient, AetherError, DuplicateAction, QuotaExceeded
from .plans import Plan, PlanCode, PlanManager, QuotaUsage

from . import streaming

__all__ = [
    "AetherClient",
    "AetherError",
    "DuplicateAction",
    "QuotaExceeded",
    "Plan",
    "PlanCode",
    "PlanManager",
    "QuotaUsage",
    "receipt",
    "streaming",
]


def __getattr__(name):
    """Load `aether_sdk.receipt` lazily.

    Keeping the submodule out of the import graph lets
    `python3 -m aether_sdk.receipt ...` run without the runpy double-import
    warning, while `from aether_sdk import receipt` keeps working.
    """
    if name == "receipt":
        import importlib

        return importlib.import_module(".receipt", __name__)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


