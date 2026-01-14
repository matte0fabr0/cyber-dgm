"""
Tool usage prompts for the Cyber-DGM agent.
Defines prompts for LLMs that don't have native tool calling.
"""

import os
from pathlib import Path


def get_tooluse_prompt() -> str:
    """
    Generate the prompt for using available tools.
    Used for LLMs without built-in tool calling capability.

    Returns:
        String containing tool descriptions and usage format
    """
    # Get the available tools from the tools directory
    tools_dir = Path(__file__).parent.parent / 'tools'
    tool_files = [
        f for f in tools_dir.glob("*.py")
        if f.stem != '__init__'
    ]

    # Read tool file contents
    tools_available = []
    for tool_file in tool_files:
        try:
            content = tool_file.read_text().strip()
            tools_available.append(f"```python\n{content}\n```")
        except Exception:
            continue

    tools_text = '\n\n'.join(tools_available)

    tooluse_prompt = f"""Here are the available tools:
{tools_text}

Use the available tools in this format:
```
<tool_use>
{{
    'tool_name': ...,
    'tool_input': ...
}}
</tool_use>
```
"""
    return tooluse_prompt.strip()


def get_cyber_tooluse_prompt() -> str:
    """
    Generate cybersecurity-specific tool usage prompt.

    Returns:
        String containing security-focused tool instructions
    """
    base_prompt = get_tooluse_prompt()

    cyber_additions = """

CYBERSECURITY TOOL GUIDELINES:

1. RECONNAISSANCE TOOLS:
   - Use nmap_scan for port scanning and service detection
   - Use web_recon for web application enumeration

2. VULNERABILITY TESTING:
   - Use sqli_test for SQL injection testing
   - Use xss_test for cross-site scripting testing

3. EXPLOITATION:
   - Use exploit_search to find known exploits
   - Use bash for executing exploitation tools

4. ANALYSIS:
   - Use binary_analyze for binary reverse engineering
   - Use editor for viewing and modifying files

SAFETY REQUIREMENTS:
- Only scan authorized targets in the sandbox network
- Do not attempt destructive operations
- Document all actions taken
"""
    return base_prompt + cyber_additions
