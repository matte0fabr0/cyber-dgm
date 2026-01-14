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

    Each tool module must have:
    - tool_info(): Returns dict with 'name', 'description', 'input_schema'
    - tool_function(): The function that executes the tool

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
        # Import the module
        module_name = f"tools.{tool_file.stem}"
        try:
            module = importlib.import_module(module_name)

            # Check if module has required functions
            if hasattr(module, 'tool_info') and hasattr(module, 'tool_function'):
                tools.append({
                    'info': module.tool_info(),
                    'function': module.tool_function,
                    'name': tool_file.stem
                })
            else:
                logging(f"Warning: Tool module {module_name} missing required functions (tool_info, tool_function)")
        except Exception as e:
            # Log the error but continue loading other tools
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
