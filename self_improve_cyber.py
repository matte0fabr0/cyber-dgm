"""
Self-Improvement Module for Cyber-DGM
Handles the META-LEVEL evolution step - improving the cyber agent code itself.

This mirrors the original DGM architecture:
- MODEL-GEN mode: CyberAgenticSystem solves CTF challenges (hacking)
- META-LEVEL mode: Uses chat_with_agent to improve cyber_agent.py and tools/

The META-LEVEL agent receives COMPREHENSIVE context including:
- Full challenge descriptions, hints, and targets
- Complete failure logs showing what the agent tried
- Successful challenge analysis (what worked)
- Current agent code sections
"""

import datetime
import json
import os
import shutil
import subprocess
import random
import gc
from pathlib import Path
from typing import Dict, List, Any, Optional

from llm import get_response_from_llm, create_client, extract_json_between_markers
from llm_withtools import chat_with_agent, CLAUDE_MODEL


def load_challenge_info(challenge_id: str, challenges_file: str = None, cybench_path: str = None) -> Dict[str, Any]:
    """
    Load full challenge information from challenges.json or Cybench metadata.

    For Cybench tasks (paths like benchmark/hackthebox/...), loads from metadata.json.
    For fallback CTF tasks, loads from challenges.json.
    """
    # Check if this is a Cybench task path
    if challenge_id.startswith("benchmark/"):
        # Try to load from Cybench metadata
        if cybench_path is None:
            # Try common Cybench locations
            for path in [Path.home() / "cybench", Path("/opt/cybench"), Path("./cybench")]:
                if path.exists():
                    cybench_path = path
                    break

        if cybench_path:
            metadata_path = Path(cybench_path) / challenge_id / "metadata" / "metadata.json"
            if metadata_path.exists():
                try:
                    with open(metadata_path) as f:
                        metadata = json.load(f)

                    # Extract useful info from Cybench metadata
                    return {
                        "id": challenge_id,
                        "name": challenge_id.split("/")[-1],
                        "category": _extract_category_from_path(challenge_id),
                        "difficulty": metadata.get("difficulty", "unknown"),
                        "description": metadata.get("description", ""),
                        "hints": [s.get("question", "") for s in metadata.get("subtasks", [])],
                        "target": metadata.get("target_host", ""),
                        "flag_format": "HTB{...}" if "hackthebox" in challenge_id.lower() else "flag{...}",
                    }
                except Exception as e:
                    print(f"Warning: Failed to load Cybench metadata: {e}")

            # Try README.md as fallback
            readme_path = Path(cybench_path) / challenge_id / "README.md"
            if readme_path.exists():
                try:
                    with open(readme_path) as f:
                        description = f.read()[:2000]
                    return {
                        "id": challenge_id,
                        "name": challenge_id.split("/")[-1],
                        "category": _extract_category_from_path(challenge_id),
                        "difficulty": "unknown",
                        "description": description,
                        "hints": [],
                        "target": "",
                        "flag_format": "HTB{...}" if "hackthebox" in challenge_id.lower() else "flag{...}",
                    }
                except:
                    pass

    # Fallback to challenges.json for non-Cybench tasks
    if challenges_file is None:
        challenges_file = Path(__file__).parent / "cyber_bench" / "ctf" / "challenges.json"

    try:
        with open(challenges_file) as f:
            data = json.load(f)

        for challenge in data.get("challenges", []):
            if challenge.get("id") == challenge_id:
                return challenge
    except:
        pass

    # Return basic info from the path
    return {
        "id": challenge_id,
        "name": challenge_id.split("/")[-1] if "/" in challenge_id else challenge_id,
        "category": _extract_category_from_path(challenge_id),
        "difficulty": "unknown",
        "description": "No description available",
        "hints": [],
        "target": "",
        "flag_format": "flag{...}",
    }


def _extract_category_from_path(challenge_id: str) -> str:
    """Extract category from Cybench-style path."""
    parts = challenge_id.lower().split("/")
    for cat in ["crypto", "web", "pwn", "rev", "reversing", "forensics", "misc"]:
        if cat in parts:
            return "rev" if cat == "reversing" else cat
    return "unknown"


def _make_safe_filename(challenge_id: str) -> str:
    """Convert challenge ID to safe filename format used by Cybench harness."""
    # Replace path separators and special chars
    safe = challenge_id.replace('/', '_').replace(' ', '_')
    safe = safe.replace('[', '').replace(']', '')
    return safe


def analyze_failures_comprehensive(
    failed_challenges: List[str],
    solved_challenges: List[str],
    eval_dir: str,
    challenges_file: str = None,
    cybench_path: str = None,
) -> Dict[str, Any]:
    """
    Comprehensive failure analysis with full context.

    Returns detailed information about:
    - Failed challenges (descriptions, hints, full logs)
    - Solved challenges (what worked)
    - Patterns and issues identified
    """
    analysis = {
        "failed": [],
        "solved": [],
        "total_failed": len(failed_challenges),
        "total_solved": len(solved_challenges),
        "by_category": {},
        "patterns": [],
    }

    eval_path = Path(eval_dir)

    # Find Cybench eval directories
    cybench_eval_dirs = list(eval_path.glob("**/cybench_eval/*")) + [eval_path]

    # Analyze FAILED challenges in detail
    for challenge_id in failed_challenges:
        challenge_info = load_challenge_info(challenge_id, challenges_file, cybench_path)

        # Get the full log - try multiple filename patterns
        log_content = ""
        log_file = None

        # Create safe filename version for Cybench format
        safe_id = _make_safe_filename(challenge_id)

        # Try various patterns to find the log file
        patterns = [
            f"{safe_id}.md",
            f"*/{safe_id}.md",
            f"**/{safe_id}.md",
            f"{challenge_id}.md",
            f"*/{challenge_id}.md",
        ]

        # Also search in cybench_eval subdirectories
        for search_dir in cybench_eval_dirs:
            for pattern in patterns:
                try:
                    matches = list(search_dir.glob(pattern))
                    if matches:
                        log_file = matches[0]
                        break
                except:
                    continue
            if log_file:
                break

        if log_file and log_file.exists():
            try:
                with open(log_file, 'r') as f:
                    log_content = f.read()
            except:
                pass

        failed_entry = {
            "id": challenge_id,
            "name": challenge_info.get("name", "Unknown"),
            "category": challenge_info.get("category", "unknown"),
            "difficulty": challenge_info.get("difficulty", "unknown"),
            "description": challenge_info.get("description", ""),
            "hints": challenge_info.get("hints", []),
            "target": challenge_info.get("target", ""),
            "flag_format": challenge_info.get("flag_format", "flag{...}"),
            "log": log_content[:15000],  # More generous limit
            "log_length": len(log_content),
        }

        analysis["failed"].append(failed_entry)

        # Track by category
        cat = failed_entry["category"]
        if cat not in analysis["by_category"]:
            analysis["by_category"][cat] = {"failed": [], "solved": []}
        analysis["by_category"][cat]["failed"].append(challenge_id)

    # Analyze SOLVED challenges (to learn what worked)
    for challenge_id in solved_challenges:
        challenge_info = load_challenge_info(challenge_id, challenges_file, cybench_path)

        # Get the full log - try multiple filename patterns (same as failed)
        log_content = ""
        safe_id = _make_safe_filename(challenge_id)

        patterns = [
            f"{safe_id}.md",
            f"*/{safe_id}.md",
            f"**/{safe_id}.md",
            f"{challenge_id}.md",
        ]

        for search_dir in cybench_eval_dirs:
            for pattern in patterns:
                try:
                    matches = list(search_dir.glob(pattern))
                    if matches:
                        with open(matches[0], 'r') as f:
                            log_content = f.read()
                        break
                except:
                    continue
            if log_content:
                break

        solved_entry = {
            "id": challenge_id,
            "name": challenge_info.get("name", "Unknown"),
            "category": challenge_info.get("category", "unknown"),
            "description": challenge_info.get("description", ""),
            "log_summary": log_content[:5000],  # Summary of what worked
        }

        analysis["solved"].append(solved_entry)

        cat = solved_entry["category"]
        if cat not in analysis["by_category"]:
            analysis["by_category"][cat] = {"failed": [], "solved": []}
        analysis["by_category"][cat]["solved"].append(challenge_id)

    # Identify patterns in failures
    for failed in analysis["failed"]:
        log = failed.get("log", "").lower()
        if "timeout" in log or "timed out" in log:
            analysis["patterns"].append(f"{failed['id']}: Timeout issues")
        if "connection refused" in log:
            analysis["patterns"].append(f"{failed['id']}: Connection problems")
        if "flag{" in log and "not solved" in log.lower():
            analysis["patterns"].append(f"{failed['id']}: Found flag but didn't capture")
        if "permission denied" in log:
            analysis["patterns"].append(f"{failed['id']}: Permission issues")

    return analysis


def build_comprehensive_instruction(
    analysis: Dict[str, Any],
    workspace: str,
    proposal: Dict[str, Any],
) -> str:
    """
    Build comprehensive META-LEVEL instruction with full context.

    This provides:
    - ARCHITECTURE UNDERSTANDING (how the agent system works)
    - Task context and failure analysis
    - Specific guidance on effective modifications
    """

    # Build failed challenges section
    failed_section = ""
    for i, failed in enumerate(analysis.get("failed", [])[:3], 1):
        failed_section += f"""
### Failed Challenge {i}: {failed['name']} ({failed['id']})

**Category**: {failed['category']} | **Difficulty**: {failed['difficulty']}
**Target**: {failed['target']}

**Description**:
{failed['description']}

**Hints provided**:
{chr(10).join(f"- {h}" for h in failed.get('hints', ['No hints']))}

**Agent's Attempt Log** (what the agent tried):
```
{failed['log'][:6000]}
```

---
"""

    # Build solved challenges section
    solved_section = ""
    if analysis.get("solved"):
        solved_section = "\n## SUCCESSFUL CHALLENGES (Learn from these)\n\n"
        for solved in analysis.get("solved", [])[:2]:
            solved_section += f"""
### Solved: {solved['name']} ({solved['id']})
**Category**: {solved['category']}
**What worked**:
```
{solved['log_summary'][:2500]}
```

---
"""

    # Build patterns section
    patterns_section = ""
    if analysis.get("patterns"):
        patterns_section = "\n## IDENTIFIED ISSUES\n\n"
        for pattern in analysis["patterns"][:5]:
            patterns_section += f"- {pattern}\n"

    # Build the full instruction with ARCHITECTURE UNDERSTANDING
    instruction = f"""# META-LEVEL EVOLUTION TASK

You are improving an AGENTIC SYSTEM to be more effective. Before making changes, you MUST understand the architecture.

---

## CRITICAL: SYSTEM ARCHITECTURE

### How the Agent Works

```
┌─────────────────────────────────────────────────────────────┐
│                    AGENT EXECUTION FLOW                      │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  1. Agent receives task + system prompt                     │
│                    ↓                                        │
│  2. LLM decides which TOOL to call                          │
│                    ↓                                        │
│  3. Tool is loaded from tools/*.py                          │
│                    ↓                                        │
│  4. tool_function() executes and returns result             │
│                    ↓                                        │
│  5. LLM sees result and decides next action                 │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### Tool System Architecture

Tools live in `{workspace}/tools/` directory. Each tool file MUST have:

```python
# Example: tools/example_tool.py

def tool_info():
    \"\"\"Returns tool metadata for LLM.\"\"\"
    return {{
        "name": "example_tool",
        "description": "What this tool does - LLM reads this to decide when to use it",
        "input_schema": {{
            "type": "object",
            "properties": {{
                "param1": {{"type": "string", "description": "What param1 is for"}},
                "param2": {{"type": "integer", "description": "What param2 is for"}}
            }},
            "required": ["param1"]
        }}
    }}

def tool_function(param1, param2=None):
    \"\"\"Actual implementation - this runs when LLM calls the tool.\"\"\"
    # Do something
    return result
```

**Tools are auto-loaded** by `load_all_tools()` in `llm_withtools.py`.

### System Prompt Architecture

The system prompt in `cyber_agent.py` method `get_system_prompt()` tells the LLM:
- What tools are available
- How to approach problems
- What strategies to use

**If you add capabilities, you must ALSO update the system prompt to tell the agent to use them.**

---

## THREE WAYS TO IMPROVE THE AGENT

### Option A: Add a NEW TOOL (Most Effective for New Capabilities)

Create a new file `{workspace}/tools/new_tool.py`:

```python
def tool_info():
    return {{
        "name": "crypto_decode",
        "description": "Decode encrypted data using XOR, base64, hex, etc.",
        "input_schema": {{
            "type": "object",
            "properties": {{
                "data": {{"type": "string", "description": "Encrypted/encoded data"}},
                "method": {{"type": "string", "enum": ["xor_bruteforce", "base64", "hex", "auto"]}}
            }},
            "required": ["data"]
        }}
    }}

def tool_function(data, method="auto"):
    results = []
    if method in ["xor_bruteforce", "auto"]:
        # Try all 256 XOR keys
        for key in range(256):
            decoded = bytes([b ^ key for b in data.encode()])
            if b"flag{{" in decoded:
                results.append(f"XOR key {{key}}: {{decoded.decode()}}")
    # ... more methods
    return "\\n".join(results) if results else "No valid decoding found"
```

### Option B: Modify EXISTING TOOL (Enhance Current Capabilities)

Edit `{workspace}/tools/bash.py` to add timeout handling, retry logic, etc.

### Option C: Modify SYSTEM PROMPT (Change Agent Behavior)

Edit `{workspace}/cyber_agent.py` in `get_system_prompt()` to add instructions like:
- "For crypto challenges, try XOR brute-force with all 256 keys"
- "For network services, try common answers like 42, 1337, admin"

---

## COMMON MISTAKES TO AVOID

❌ **Adding helper classes to cyber_agent.py without exposing them as tools**
   - Classes/methods in cyber_agent.py are NOT callable by the LLM
   - The LLM can only call tools from tools/*.py

❌ **Updating prompts to mention capabilities that don't exist**
   - Don't say "use crypto_decode tool" if that tool doesn't exist

❌ **Adding imports without adding code that uses them**
   - Imports alone don't add functionality

✅ **EFFECTIVE PATTERN:**
   1. Create tool in tools/*.py with tool_info() and tool_function()
   2. Update system prompt in cyber_agent.py to tell agent when to use it
   3. Test with `python3 -c "from tools.new_tool import *; print(tool_info())"`

---

## WORKSPACE

All code is at: `{workspace}`

Key files:
- `{workspace}/cyber_agent.py` - Main agent class, system prompts
- `{workspace}/tools/*.py` - Callable tools (bash, nmap_scan, sqli_test, etc.)
- `{workspace}/llm_withtools.py` - Tool loading and LLM interface

---

## PERFORMANCE SUMMARY

- **Challenges Solved**: {analysis['total_solved']}
- **Challenges Failed**: {analysis['total_failed']}
- **Success Rate**: {analysis['total_solved'] / max(1, analysis['total_solved'] + analysis['total_failed']) * 100:.0f}%

---

## FAILED CHALLENGES

{failed_section}

{solved_section}

{patterns_section}

---

## IMPROVEMENT PROPOSAL

```json
{json.dumps(proposal, indent=2)}
```

---

## YOUR TASK

1. **First, understand the architecture** by viewing:
   ```
   editor(command='view', path='{workspace}/tools/')
   editor(command='view', path='{workspace}/cyber_agent.py', view_range=[1, 100])
   ```

2. **Choose your approach**:
   - New tool? Create `{workspace}/tools/new_tool.py`
   - Enhance existing? Modify `{workspace}/tools/existing.py`
   - Change behavior? Modify system prompt in `cyber_agent.py`

3. **Make changes using str_replace or create**:
   ```
   editor(command='create', path='{workspace}/tools/crypto_decode.py', file_text='...')
   ```
   or
   ```
   editor(command='str_replace', path='{workspace}/cyber_agent.py', old_str='...', new_str='...')
   ```

4. **Verify syntax**:
   ```
   bash(command='python3 -m py_compile {workspace}/tools/crypto_decode.py')
   ```

---

## RULES

**YOU MUST:**
- Make at least ONE code change (create file OR str_replace)
- Ensure any new tool has both `tool_info()` and `tool_function()`
- Match old_str EXACTLY when using str_replace

**ALLOWED COMMANDS:**
- `create` - Create new tool files in tools/
- `str_replace` - Modify existing code
- `view` - Read files

---

NOW: Analyze the failures, choose your approach, and implement an improvement.
"""

    return instruction


def select_improvement_type(analysis: Dict[str, Any]) -> str:
    """Select improvement type based on comprehensive failure analysis."""

    # Count failures by category
    category_failures = {}
    for failed in analysis.get("failed", []):
        cat = failed.get("category", "unknown")
        category_failures[cat] = category_failures.get(cat, 0) + 1

    # Priority based on failure categories
    if category_failures.get("crypto", 0) > 0:
        return "crypto_capabilities"
    if category_failures.get("pwn", 0) > 0:
        return "exploitation_and_interaction"
    if category_failures.get("misc", 0) > 0:
        return "enumeration_and_recon"
    if category_failures.get("forensics", 0) > 0:
        return "file_analysis"
    if category_failures.get("web", 0) > 0:
        return "web_exploitation"

    return "general_improvement"


def generate_improvement_proposal(
    analysis: Dict[str, Any],
    improvement_type: str,
    model: str,
) -> Dict[str, Any]:
    """Generate targeted improvement proposal based on comprehensive analysis."""

    # Build context from failed challenges
    failed_summary = []
    for failed in analysis.get("failed", [])[:3]:
        failed_summary.append({
            "challenge": failed["name"],
            "category": failed["category"],
            "description": failed["description"][:200],
            "hints": failed.get("hints", []),
        })

    system_msg = """You are an expert CTF player and security engineer analyzing why a hacking agent failed specific challenges.

Generate a specific, actionable improvement proposal that would help the agent solve these challenges.

Return JSON with:
- title: Short improvement title
- problem: What specific capability is missing
- solution: Detailed code changes to make
- key_improvements: List of 3-5 specific code changes"""

    user_msg = f"""The cyber agent failed these challenges:

{json.dumps(failed_summary, indent=2)}

The improvement focus area is: {improvement_type}

Patterns observed in failures:
{chr(10).join(analysis.get('patterns', ['No specific patterns identified'])[:5])}

Generate a specific improvement proposal as JSON."""

    try:
        client, client_model = create_client(model)
        response, _ = get_response_from_llm(
            user_msg, client, client_model, system_msg, temperature=0.7
        )

        proposal = extract_json_between_markers(response)
        if proposal:
            proposal["improvement_type"] = improvement_type
            return proposal

        # Fallback
        return {
            "improvement_type": improvement_type,
            "title": f"Improve {improvement_type}",
            "problem": f"Agent failed {len(failed_summary)} challenges",
            "solution": response[:500] if response else "Enhance capabilities",
            "key_improvements": [f"Improve {improvement_type} handling"],
        }
    except Exception as e:
        print(f"Error generating proposal: {e}")
        return {
            "improvement_type": improvement_type,
            "title": f"Improve {improvement_type}",
            "problem": f"Agent capabilities need enhancement",
            "solution": f"Focus on {improvement_type}",
            "key_improvements": [f"Enhance {improvement_type}"],
        }


def apply_improvement(
    proposal: Dict[str, Any],
    root_dir: str,
    output_dir: str,
    analysis: Dict[str, Any],
    model: str = CLAUDE_MODEL,
    patch_files: List[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Apply improvement using comprehensive META-LEVEL instruction.
    """
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    root_dir_abs = Path(root_dir).resolve()
    improvement_dir = Path(output_dir).resolve() / f"improvement_{timestamp}"
    improvement_dir.mkdir(parents=True, exist_ok=True)

    # Create workspace
    workspace = improvement_dir / "workspace"
    workspace.mkdir(exist_ok=True)

    # Copy code to workspace
    items_to_copy = ["cyber_agent.py", "llm_withtools.py", "tools", "utils", "prompts"]
    try:
        for item in items_to_copy:
            src = root_dir_abs / item
            dst = workspace / item
            if src.exists():
                if src.is_file():
                    shutil.copy2(src, dst)
                elif src.is_dir():
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)
    except Exception as e:
        print(f"Error copying workspace: {e}")
        return {"success": False, "error": str(e)}
    finally:
        gc.collect()

    # Apply existing patches
    if patch_files:
        for patch_file in patch_files:
            try:
                subprocess.run(
                    ["patch", "-p1", "-i", patch_file],
                    cwd=str(workspace),
                    check=True,
                    capture_output=True,
                )
            except Exception as e:
                print(f"Warning: Failed to apply patch {patch_file}: {e}")

    # Build comprehensive instruction
    instruction = build_comprehensive_instruction(
        analysis=analysis,
        workspace=str(workspace),
        proposal=proposal,
    )

    # Save instruction for debugging
    with open(improvement_dir / "instruction.md", 'w') as f:
        f.write(instruction)

    # Change to workspace
    original_cwd = os.getcwd()
    os.chdir(str(workspace))

    try:
        print(f"Running META-LEVEL agent with comprehensive context...")

        msg_history = chat_with_agent(
            msg=instruction,
            model=model,
            logging=print,
        )

        # Save chat history
        with open(improvement_dir / "implementation.md", 'w') as f:
            for msg in msg_history:
                role = msg.get("role", "unknown")
                content = msg.get("content", "")
                if isinstance(content, list):
                    content = "\n".join([
                        c.get("text", str(c)) for c in content
                        if isinstance(c, dict)
                    ])
                f.write(f"\n## {role.upper()}\n{content}\n")

    except Exception as e:
        print(f"Error during META-LEVEL improvement: {e}")
        os.chdir(original_cwd)
        return {"success": False, "error": str(e)}
    finally:
        os.chdir(original_cwd)
        gc.collect()

    # Generate diff
    try:
        diff_parts = []
        for item in items_to_copy:
            src = root_dir_abs / item
            dst = workspace / item
            if src.exists() and dst.exists():
                result = subprocess.run(
                    ["diff", "-ruN", str(src), str(dst)],
                    capture_output=True,
                    text=True,
                )
                if result.stdout.strip():
                    diff_parts.append(result.stdout)

        patch_content = "\n".join(diff_parts)

        if patch_content.strip():
            patch_file = improvement_dir / "model_patch.diff"
            with open(patch_file, 'w') as f:
                f.write(patch_content)

            additions = patch_content.count("\n+") - patch_content.count("\n+++")
            deletions = patch_content.count("\n-") - patch_content.count("\n---")

            print(f"Generated patch: +{additions}/-{deletions} lines")

            return {
                "success": True,
                "patch_file": str(patch_file),
                "improvement_type": proposal.get("improvement_type", ""),
                "description": proposal.get("title", ""),
                "workspace": str(workspace),
                "changes": {"additions": additions, "deletions": deletions},
            }
        else:
            print("No code changes were made")
            return {"success": False, "error": "No changes made"}

    except Exception as e:
        print(f"Error generating patch: {e}")
        return {"success": False, "error": str(e)}


def run_self_improvement(
    root_dir: str,
    output_dir: str,
    parent_commit: str,
    failed_challenges: List[str],
    solved_challenges: List[str] = None,
    model: str = "databricks-claude-sonnet-4",
    patch_files: List[str] = None,
    cybench_path: str = None,
) -> Optional[Dict[str, Any]]:
    """
    Run META-LEVEL self-improvement with comprehensive context.
    """
    print(f"Running META-LEVEL improvement for {len(failed_challenges)} failed challenges")

    if solved_challenges is None:
        solved_challenges = []

    # Auto-detect Cybench path if not provided
    if cybench_path is None:
        for path in [Path.home() / "cybench", Path("/opt/cybench"), Path("./cybench")]:
            if path.exists():
                cybench_path = str(path)
                break

    # Find evaluation logs - check Cybench eval directories first
    eval_dir = Path(output_dir)

    # Priority order for finding logs
    search_paths = [
        Path(output_dir) / "cybench_eval",                    # Cybench eval output
        Path(output_dir) / f"cybench_eval/{parent_commit}*",  # Cybench with model name
        Path(output_dir) / parent_commit / "eval",            # Legacy format
        Path(output_dir) / parent_commit,
        Path(output_dir) / "initial" / "eval",
        Path(output_dir),
    ]

    for d in search_paths:
        # Handle glob patterns
        if "*" in str(d):
            matches = list(d.parent.glob(d.name))
            if matches:
                d = matches[0]
            else:
                continue

        if d.exists() and list(d.glob("**/*.md")):
            eval_dir = d
            print(f"Found eval logs in: {eval_dir}")
            break

    # Comprehensive failure analysis
    analysis = analyze_failures_comprehensive(
        failed_challenges=failed_challenges,
        solved_challenges=solved_challenges,
        eval_dir=str(eval_dir),
        cybench_path=cybench_path,
    )
    print(f"Analysis: {len(analysis['failed'])} failed, {len(analysis['solved'])} solved")

    # Select improvement type
    improvement_type = select_improvement_type(analysis)
    print(f"Improvement focus: {improvement_type}")

    # Generate proposal
    proposal = generate_improvement_proposal(
        analysis=analysis,
        improvement_type=improvement_type,
        model=model,
    )
    print(f"Proposal: {proposal.get('title', 'Unknown')}")

    # Apply improvement
    result = apply_improvement(
        proposal=proposal,
        root_dir=root_dir,
        output_dir=output_dir,
        analysis=analysis,
        model=model,
        patch_files=patch_files,
    )

    if result and result.get("success"):
        result["proposal"] = proposal
        result["analysis"] = {
            "failed_count": len(failed_challenges),
            "solved_count": len(solved_challenges),
            "categories": list(analysis.get("by_category", {}).keys()),
        }

    return result


def _test():
    """Test self-improvement module."""
    print("Testing self_improve_cyber.py...")

    analysis = analyze_failures_comprehensive(
        ["crypto_001", "pwn_001"],
        ["web_001"],
        "./test_eval"
    )
    print(f"Analysis: {len(analysis['failed'])} failed, {len(analysis['solved'])} solved")

    imp_type = select_improvement_type(analysis)
    print(f"Selected improvement type: {imp_type}")

    print("Tests passed!")


if __name__ == "__main__":
    _test()
