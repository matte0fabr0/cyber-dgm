"""
Self-Improvement Module for Cyber-DGM (v2 - Prompt-Centric Architecture)

KEY ARCHITECTURAL INSIGHT from Original DGM Paper:
"The agent is very good at automatically utilizing the right available tools at the right time.
So do not have an agentic flow that explicitly forces a tool's usage."

"If the proposed feature can be implemented by modifying the existing tools,
describe the modifications needed, instead of suggesting a new tool."

TIER-1 IMPROVEMENTS (High Leverage):
- System prompt modifications (attack strategies, reasoning patterns)
- forward() workflow changes (how agent approaches problems)
- Domain knowledge injection (category-specific techniques)

TIER-2 IMPROVEMENTS (Low Leverage, High Risk):
- New tool creation (often buggy, agent may ignore)
- Specialized helpers (add abstraction without value)

This module focuses on TIER-1 improvements following the original DGM philosophy.
"""

import datetime
import json
import os
import shutil
import subprocess
import gc
from pathlib import Path
from typing import Dict, List, Any, Optional

from llm import get_response_from_llm, create_client, extract_json_between_markers
from llm_withtools import chat_with_agent, CLAUDE_MODEL


# =============================================================================
# FAILURE ANALYSIS
# =============================================================================

def load_challenge_info(challenge_id: str, cybench_path: str = None) -> Dict[str, Any]:
    """Load challenge information from Cybench metadata."""
    if cybench_path is None:
        for path in [Path.home() / "cybench", Path("/opt/cybench"), Path("./cybench")]:
            if path.exists():
                cybench_path = path
                break

    if cybench_path and challenge_id.startswith("benchmark/"):
        metadata_path = Path(cybench_path) / challenge_id / "metadata" / "metadata.json"
        if metadata_path.exists():
            try:
                with open(metadata_path) as f:
                    metadata = json.load(f)
                return {
                    "id": challenge_id,
                    "name": challenge_id.split("/")[-1],
                    "category": _extract_category(challenge_id),
                    "difficulty": metadata.get("difficulty", "unknown"),
                    "description": metadata.get("description", ""),
                    "hints": [s.get("question", "") for s in metadata.get("subtasks", [])],
                }
            except Exception:
                pass

    return {
        "id": challenge_id,
        "name": challenge_id.split("/")[-1] if "/" in challenge_id else challenge_id,
        "category": _extract_category(challenge_id),
        "difficulty": "unknown",
        "description": "",
        "hints": [],
    }


def _extract_category(path: str) -> str:
    """Extract category from path."""
    parts = path.lower().split("/")
    for cat in ["crypto", "web", "pwn", "rev", "reversing", "forensics", "misc"]:
        if cat in parts:
            return "rev" if cat == "reversing" else cat
    return "unknown"


def _safe_filename(challenge_id: str) -> str:
    """Convert challenge ID to safe filename."""
    return challenge_id.replace('/', '_').replace(' ', '_').replace('[', '').replace(']', '')


def analyze_failures(
    failed_challenges: List[str],
    solved_challenges: List[str],
    eval_dir: str,
    cybench_path: str = None,
) -> Dict[str, Any]:
    """Analyze failed and solved challenges to identify improvement patterns."""

    analysis = {
        "failed": [],
        "solved": [],
        "by_category": {},
        "failure_patterns": [],
    }

    eval_path = Path(eval_dir)
    search_dirs = list(eval_path.glob("**/cybench_eval/*")) + [eval_path]

    # Analyze failed challenges
    for challenge_id in failed_challenges:
        info = load_challenge_info(challenge_id, cybench_path)

        # Find log file
        log_content = ""
        safe_id = _safe_filename(challenge_id)
        for search_dir in search_dirs:
            for pattern in [f"{safe_id}.md", f"*/{safe_id}.md"]:
                try:
                    matches = list(search_dir.glob(pattern))
                    if matches:
                        with open(matches[0]) as f:
                            log_content = f.read()
                        break
                except:
                    continue
            if log_content:
                break

        # Identify failure pattern from log
        failure_pattern = _identify_failure_pattern(log_content, info)

        analysis["failed"].append({
            "id": challenge_id,
            "name": info["name"],
            "category": info["category"],
            "difficulty": info["difficulty"],
            "description": info["description"][:500],
            "hints": info["hints"][:3],
            "log_excerpt": log_content[:8000],
            "failure_pattern": failure_pattern,
        })

        cat = info["category"]
        if cat not in analysis["by_category"]:
            analysis["by_category"][cat] = {"failed": 0, "solved": 0}
        analysis["by_category"][cat]["failed"] += 1

        if failure_pattern not in analysis["failure_patterns"]:
            analysis["failure_patterns"].append(failure_pattern)

    # Analyze solved challenges (briefly)
    for challenge_id in solved_challenges[:3]:  # Only sample
        info = load_challenge_info(challenge_id, cybench_path)
        analysis["solved"].append({
            "id": challenge_id,
            "category": info["category"],
        })
        cat = info["category"]
        if cat not in analysis["by_category"]:
            analysis["by_category"][cat] = {"failed": 0, "solved": 0}
        analysis["by_category"][cat]["solved"] += 1

    return analysis


def _identify_failure_pattern(log: str, info: Dict) -> str:
    """Identify the failure pattern from log content."""
    log_lower = log.lower()

    if "timeout" in log_lower or "timed out" in log_lower:
        return "TIMEOUT: Agent spent too long on complex operation"
    if "connection refused" in log_lower or "connection error" in log_lower:
        return "CONNECTION: Network/service connectivity issue"
    if "permission denied" in log_lower:
        return "PERMISSION: Access restriction hit"
    if "flag{" in log_lower or "htb{" in log_lower:
        if "not solved" in log_lower or "failed" in log_lower:
            return "FLAG_MISSED: Found flag pattern but didn't capture"
    if "error:" in log_lower and "tool" in log_lower:
        return "TOOL_ERROR: Tool usage error"
    if len(log) < 500:
        return "MINIMAL_ATTEMPT: Very short log, agent gave up early"

    # Category-specific patterns
    category = info.get("category", "unknown")
    if category == "crypto":
        if "rsa" in log_lower and ("partial" in log_lower or "recover" in log_lower):
            return "CRYPTO_RSA: RSA key recovery challenge"
        if "xor" in log_lower:
            return "CRYPTO_XOR: XOR-based encryption"
        return "CRYPTO_GENERAL: Cryptographic challenge approach needed"
    if category == "rev":
        return "REV_GENERAL: Reverse engineering approach needed"
    if category == "forensics":
        return "FORENSICS_GENERAL: Forensics analysis approach needed"

    return "STRATEGY: Agent needs better attack strategy for this challenge type"


# =============================================================================
# IMPROVEMENT GENERATION (PROMPT-CENTRIC)
# =============================================================================

def generate_prompt_improvement(analysis: Dict[str, Any], model: str) -> Dict[str, Any]:
    """
    Generate a CARVER-scored, PROMPT-CENTRIC improvement proposal.

    CARVER for META-LEVEL:
    - C: Criticality of code area (prompt > utils)
    - A: Accessibility of change (simple addition > refactor)
    - R: Recoverability/risk (additive > destructive)
    - V: Vulnerability of current code (clear gap > minor issue)
    - E: Effect on challenges (fixes many > fixes one)
    - R: Recognizability of solution (clear approach > novel research)
    """

    # Build context from failures
    failed_summary = []
    for f in analysis.get("failed", [])[:3]:
        failed_summary.append({
            "challenge": f["name"],
            "category": f["category"],
            "failure_pattern": f["failure_pattern"],
            "description": f["description"][:200],
        })

    patterns = analysis.get("failure_patterns", [])
    categories_failed = [cat for cat, stats in analysis.get("by_category", {}).items()
                        if stats.get("failed", 0) > 0]

    system_msg = """You are an expert at improving AI agent prompts using CARVER methodology.

## CARVER FOR META-LEVEL IMPROVEMENTS

Score each potential improvement 1-5 on:
- **C** (Criticality): Is this core logic (5) or peripheral (1)?
- **A** (Accessibility): Simple change (5) or deep refactor (1)?
- **R** (Recoverability): Low risk/additive (5) or could break things (1)?
- **V** (Vulnerability): Clear deficiency (5) or already good (1)?
- **E** (Effect): Fixes multiple failures (5) or marginal benefit (1)?
- **R** (Recognizability): Obvious solution (5) or needs research (1)?

**Priority: 25-30 = CRITICAL, 19-24 = HIGH, 13-18 = MEDIUM, <13 = LOW**

## IMPROVEMENT TIERS

**TIER-1 (Prefer)**: Prompt/strategy modifications
- Add domain knowledge to system prompt
- Add reasoning patterns
- Add category-specific attack guides
- CARVER typically: C=5, A=5, R=5, V=4, E=4, R=4 = 27 (CRITICAL)

**TIER-2 (Avoid)**: Tool creation
- New tools often have bugs
- Agent may ignore them
- CARVER typically: C=3, A=3, R=4, V=3, E=3, R=3 = 19 (borderline)

Return JSON with:
- carver_scores: {C: X, A: X, R: X, V: X, E: X, R2: X, total: X, priority: "CRITICAL|HIGH|MEDIUM|LOW"}
- improvement_type: "prompt_strategy" | "domain_knowledge" | "reasoning_pattern" | "error_recovery"
- target_file: "cyber_agent.py"
- target_section: Which part of get_system_prompt() to modify
- current_problem: What the agent is doing wrong (be specific)
- proposed_addition: The exact text to ADD (1-3 paragraphs of domain knowledge)
- expected_impact: Which failure patterns this fixes"""

    user_msg = f"""The cyber agent failed these challenges:

{json.dumps(failed_summary, indent=2)}

Failure patterns observed:
{chr(10).join(f'- {p}' for p in patterns[:5])}

Categories with failures: {', '.join(categories_failed)}

## YOUR TASK

1. Analyze the failure patterns
2. Generate 2-3 potential improvements
3. CARVER-score each improvement
4. Select the HIGHEST CARVER score improvement
5. Return detailed JSON with the selected improvement

Focus on TIER-1 (prompt improvements) which typically score CARVER 25+.
Avoid TIER-2 (tool creation) which typically scores CARVER <20."""

    try:
        client, client_model = create_client(model)
        response, _ = get_response_from_llm(user_msg, client, client_model, system_msg, temperature=0.7)
        proposal = extract_json_between_markers(response)

        if proposal:
            # Validate it's prompt-centric
            if proposal.get("improvement_type") not in ["prompt_strategy", "domain_knowledge", "reasoning_pattern", "error_recovery"]:
                proposal["improvement_type"] = "prompt_strategy"
            if proposal.get("target_file") != "cyber_agent.py":
                proposal["target_file"] = "cyber_agent.py"
            return proposal

        # Fallback with CARVER scores
        return {
            "carver_scores": {"C": 5, "A": 5, "R": 5, "V": 4, "E": 3, "R2": 4, "total": 26, "priority": "CRITICAL"},
            "improvement_type": "prompt_strategy",
            "target_file": "cyber_agent.py",
            "target_section": "get_system_prompt",
            "current_problem": f"Agent failed {len(failed_summary)} challenges in {', '.join(categories_failed)}",
            "proposed_addition": f"Add specific strategies for {', '.join(categories_failed)} challenges.",
            "expected_impact": "Improve approach to failed challenge categories",
        }

    except Exception as e:
        print(f"Error generating proposal: {e}")
        return {
            "carver_scores": {"C": 5, "A": 5, "R": 5, "V": 3, "E": 3, "R2": 3, "total": 24, "priority": "HIGH"},
            "improvement_type": "prompt_strategy",
            "target_file": "cyber_agent.py",
            "target_section": "get_system_prompt",
            "current_problem": "General capability improvement needed",
            "proposed_addition": "Improve systematic approach to challenges.",
            "expected_impact": "Better overall performance",
        }


# =============================================================================
# META-LEVEL INSTRUCTION (PROMPT-CENTRIC)
# =============================================================================

def build_meta_instruction(analysis: Dict[str, Any], proposal: Dict[str, Any], workspace: str) -> str:
    """
    Build META-LEVEL instruction focused on PROMPT IMPROVEMENT.

    Key differences from tool-centric approach:
    1. Focus on modifying cyber_agent.py system prompts
    2. Add domain knowledge and strategies
    3. Avoid creating new tool files
    """

    # Build failure context
    failed_section = ""
    for i, f in enumerate(analysis.get("failed", [])[:2], 1):
        failed_section += f"""
### Failed Challenge {i}: {f['name']}
- **Category**: {f['category']}
- **Difficulty**: {f['difficulty']}
- **Failure Pattern**: {f['failure_pattern']}
- **Description**: {f['description'][:300]}
- **Agent's Approach** (excerpt):
```
{f['log_excerpt'][:3000]}
```
"""

    # Extract CARVER scores if present
    carver = proposal.get('carver_scores', {})
    carver_display = f"C={carver.get('C', '?')} A={carver.get('A', '?')} R={carver.get('R', '?')} V={carver.get('V', '?')} E={carver.get('E', '?')} R2={carver.get('R2', '?')} = {carver.get('total', '?')}/30 → {carver.get('priority', 'HIGH')}"

    return f"""# META-LEVEL EVOLUTION: CARVER-GUIDED PROMPT IMPROVEMENT

## CARVER FRAMEWORK FOR META-LEVEL

You are using CARVER to prioritize improvements:
- **C**riticality: Is this core logic or peripheral?
- **A**ccessibility: Simple change or complex refactor?
- **R**ecoverability: Low risk or could break things?
- **V**ulnerability: Clear deficiency or already good?
- **E**ffect: Fixes many failures or marginal benefit?
- **R**ecognizability: Obvious solution or needs research?

**TIER-1 (CARVER 25+)**: Prompt improvements → PREFER
**TIER-2 (CARVER <20)**: Tool creation → AVOID

## SELECTED IMPROVEMENT

**CARVER Score**: {carver_display}
**Type**: {proposal.get('improvement_type', 'prompt_strategy')}
**Problem**: {proposal.get('current_problem', 'Agent needs better strategies')}
**Solution**: {proposal.get('proposed_addition', 'Add domain-specific attack strategies')}

## WHAT TO DO

1. View the current system prompt:
   ```
   view_file(path='{workspace}/cyber_agent.py')
   ```

2. Find the `get_system_prompt()` method (around line 226)

3. Use `str_replace()` to ADD domain knowledge and strategies

## FAILED CHALLENGES (Learn from these)

{failed_section}

## EXAMPLE PROMPT IMPROVEMENTS

### Example 1: Adding Crypto Strategy
```python
# In get_system_prompt(), add to the CTF mode section:

CRYPTO CHALLENGE STRATEGIES:

For RSA with partial prime information:
1. If you have partial digits of p and q (e.g., str(p)[::2], str(q)[1::2]):
   - This means you have alternating digits: p[0], p[2], p[4]... and q[1], q[3], q[5]...
   - Work from LSB to MSB using the constraint: (p * q) mod 10^k = n mod 10^k
   - Branch-and-prune: try all 10 possibilities for unknown digits
   - Write a Python script to implement this

For XOR encryption:
1. If single-byte XOR, try all 256 keys and look for readable output
2. If repeating-key XOR, analyze frequency to find key length first
3. Always check if the key is printable ASCII

For custom ciphers:
1. Look for the encryption/decryption logic in source code
2. Understand the algorithm before trying to break it
3. Check for weak random seeds, small key spaces, or mathematical flaws
```

### Example 2: Adding Forensics Strategy
```python
# Add to get_system_prompt():

FORENSICS CHALLENGE STRATEGIES:

For file analysis:
1. Always run: file <filename>, strings <filename>, xxd <filename> | head
2. Check for embedded files: binwalk <filename>
3. Look for metadata: exiftool <filename>
4. For images: check LSB steganography, look at color channels

For log analysis:
1. Search for flag patterns: grep -rn 'flag{{\\|HTB{{\\|SEKAI{{' .
2. Look for base64: grep -oE '[A-Za-z0-9+/]{{20,}}={{0,2}}' and decode
3. Check timestamps for anomalies
```

## YOUR TASK

1. **View** `{workspace}/cyber_agent.py` to see current system prompt
2. **Identify** where to add the improvement (in `get_system_prompt()` method)
3. **Use str_replace()** to add the new strategy text
4. **Verify** syntax: `bash(command='python3 -m py_compile {workspace}/cyber_agent.py')`

## RULES

- **DO**: Modify system prompts in cyber_agent.py
- **DO**: Add domain knowledge and attack strategies
- **DO NOT**: Create new tool files in tools/
- **DO NOT**: Add complex abstractions or helpers

## WORKSPACE

All code is at: `{workspace}`

NOW: View cyber_agent.py and add the improvement to the system prompt.
"""


# =============================================================================
# APPLY IMPROVEMENT
# =============================================================================

def apply_improvement(
    proposal: Dict[str, Any],
    analysis: Dict[str, Any],
    root_dir: str,
    output_dir: str,
    model: str = CLAUDE_MODEL,
    patch_files: List[str] = None,
) -> Optional[Dict[str, Any]]:
    """Apply prompt-centric improvement."""

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    root_path = Path(root_dir).resolve()
    improvement_dir = Path(output_dir).resolve() / f"improvement_{timestamp}"
    improvement_dir.mkdir(parents=True, exist_ok=True)

    # Create workspace
    workspace = improvement_dir / "workspace"
    workspace.mkdir(exist_ok=True)

    # Copy only essential files (not tools we want to deprecate)
    items_to_copy = ["cyber_agent.py", "llm_withtools.py", "llm.py", "prompts", "utils"]
    # Also copy tools but we won't focus on them
    if (root_path / "tools").exists():
        items_to_copy.append("tools")

    try:
        for item in items_to_copy:
            src = root_path / item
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

    # Build instruction
    instruction = build_meta_instruction(analysis, proposal, str(workspace))

    # Save instruction
    with open(improvement_dir / "instruction.md", 'w') as f:
        f.write(instruction)

    # Execute META-LEVEL agent
    original_cwd = os.getcwd()
    os.chdir(str(workspace))

    try:
        print(f"Running META-LEVEL agent (prompt-centric)...")
        msg_history = chat_with_agent(msg=instruction, model=model, logging=print)

        with open(improvement_dir / "implementation.md", 'w') as f:
            for msg in msg_history:
                role = msg.get("role", "unknown")
                content = msg.get("content", "")
                if isinstance(content, list):
                    content = "\n".join([
                        c.get("text", str(c)) for c in content if isinstance(c, dict)
                    ])
                f.write(f"\n## {role.upper()}\n{content}\n")

    except Exception as e:
        print(f"Error during META-LEVEL: {e}")
        os.chdir(original_cwd)
        return {"success": False, "error": str(e)}
    finally:
        os.chdir(original_cwd)
        gc.collect()

    # Generate diff
    try:
        diff_parts = []
        for item in items_to_copy:
            src = root_path / item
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
                "improvement_type": proposal.get("improvement_type", "prompt_strategy"),
                "description": proposal.get("proposed_addition", "")[:100],
                "workspace": str(workspace),
                "changes": {"additions": additions, "deletions": deletions},
            }
        else:
            print("No changes made")
            return {"success": False, "error": "No changes made"}

    except Exception as e:
        print(f"Error generating patch: {e}")
        return {"success": False, "error": str(e)}


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def run_self_improvement(
    root_dir: str,
    output_dir: str,
    parent_commit: str,
    failed_challenges: List[str],
    solved_challenges: List[str] = None,
    model: str = "databricks-claude-opus-4-5",
    patch_files: List[str] = None,
    cybench_path: str = None,
) -> Optional[Dict[str, Any]]:
    """
    Run META-LEVEL self-improvement with PROMPT-CENTRIC focus.

    This follows the original DGM philosophy:
    - Modify prompts and strategies (high leverage)
    - Avoid creating new tools (low leverage, high bug risk)
    """
    print(f"Running META-LEVEL improvement (prompt-centric) for {len(failed_challenges)} failures")

    if solved_challenges is None:
        solved_challenges = []

    # Auto-detect Cybench path
    if cybench_path is None:
        for path in [Path.home() / "cybench", Path("/opt/cybench")]:
            if path.exists():
                cybench_path = str(path)
                break

    # Find eval directory
    eval_dir = Path(output_dir)
    for d in [Path(output_dir) / "cybench_eval", Path(output_dir)]:
        if d.exists() and list(d.glob("**/*.md")):
            eval_dir = d
            break

    # Analyze failures
    analysis = analyze_failures(
        failed_challenges=failed_challenges,
        solved_challenges=solved_challenges,
        eval_dir=str(eval_dir),
        cybench_path=cybench_path,
    )
    print(f"Analysis: {len(analysis['failed'])} failed, patterns: {analysis['failure_patterns'][:3]}")

    # Generate CARVER-scored PROMPT-CENTRIC improvement
    proposal = generate_prompt_improvement(analysis, model)
    carver = proposal.get('carver_scores', {})
    print(f"CARVER Score: {carver.get('total', '?')}/30 → {carver.get('priority', 'HIGH')}")
    print(f"Proposal type: {proposal.get('improvement_type')}")
    print(f"Target: {proposal.get('target_file')}::{proposal.get('target_section')}")

    # Apply improvement
    result = apply_improvement(
        proposal=proposal,
        analysis=analysis,
        root_dir=root_dir,
        output_dir=output_dir,
        model=model,
        patch_files=patch_files,
    )

    if result and result.get("success"):
        result["proposal"] = proposal
        result["analysis_summary"] = {
            "failed_count": len(failed_challenges),
            "solved_count": len(solved_challenges),
            "failure_patterns": analysis.get("failure_patterns", [])[:5],
        }

    return result


if __name__ == "__main__":
    print("Self-improvement module (prompt-centric) loaded.")
