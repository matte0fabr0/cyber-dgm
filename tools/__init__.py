"""
Tool loader for Cyber-DGM.
Dynamically loads all tools from the tools directory.
"""

from pathlib import Path
import importlib
from typing import List, Dict, Any, Callable


def load_all_tools(logging: Callable = print) -> List[Dict[str, Any]]:
    """
    Load all available tools from the tools directory.

    Each tool module can provide tools in two ways:
    1. Single tool: tool_info() + tool_function()
    2. Multiple tools: get_all_tools() returns list of {'info': ..., 'function': ...}

    Args:
        logging: Logging function to use for messages

    Returns:
        List of tool dictionaries with 'info', 'function', and 'name' keys
    """
    tools_dir = Path(__file__).parent
    tools = []

    # Get all Python files in the tools directory (excluding __init__.py)
    tool_files = [f for f in tools_dir.glob("*.py") if f.stem != "__init__"]

    for tool_file in tool_files:
        module_name = f"tools.{tool_file.stem}"
        try:
            module = importlib.import_module(module_name)

            # Method 1: Check for get_all_tools() which returns multiple tools
            if hasattr(module, 'get_all_tools'):
                try:
                    all_tools = module.get_all_tools()
                    for tool in all_tools:
                        tools.append({
                            'info': tool['info'],
                            'function': tool['function'],
                            'name': tool['info']['name']
                        })
                except Exception as e:
                    logging(f"Error loading tools from {module_name}.get_all_tools(): {e}")

            # Method 2: Single tool with tool_info() + tool_function()
            if hasattr(module, 'tool_info') and hasattr(module, 'tool_function'):
                info = module.tool_info()
                # Avoid duplicates if get_all_tools also provided this tool
                if not any(t['info']['name'] == info['name'] for t in tools):
                    tools.append({
                        'info': info,
                        'function': module.tool_function,
                        'name': info['name']
                    })
            elif not hasattr(module, 'get_all_tools'):
                # Only warn if neither method is available
                logging(f"Warning: Tool module {module_name} missing required functions")

        except Exception as e:
            logging(f"Failed to import {module_name}: {e}")

    return tools


def get_tool_by_name(name: str, logging: Callable = print) -> Dict[str, Any]:
    """
    Get a specific tool by name.

    Args:
        name: Name of the tool to get
        logging: Logging function

    Returns:
        Tool dictionary or None if not found
    """
    tools = load_all_tools(logging=logging)
    for tool in tools:
        if tool['name'] == name or tool['info']['name'] == name:
            return tool
    return None
