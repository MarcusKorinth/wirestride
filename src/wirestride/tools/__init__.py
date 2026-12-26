"""Built-in tool adapters."""

from wirestride.tools.base import CommandAdapter, ToolAdapter
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.script import ScriptAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter

__all__ = ["CommandAdapter", "DumpcapAdapter", "ScriptAdapter", "TcpdumpAdapter", "ToolAdapter"]
