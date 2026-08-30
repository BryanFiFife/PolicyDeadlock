"""PolicyDeadlock: deterministic contradiction detection for AI agent policy stacks."""
from .core import PolicyError,analyze,load_policy
__all__=["PolicyError","analyze","load_policy"]
__version__="0.1.0"
