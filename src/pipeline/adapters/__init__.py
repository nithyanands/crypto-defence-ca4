from .base import ToolAdapter, RunResult
from .hashcat_adapter import HashcatAdapter
from .john_adapter import JohnAdapter

__all__ = ["ToolAdapter", "RunResult", "HashcatAdapter", "JohnAdapter"]
