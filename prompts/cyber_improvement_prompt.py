"""
Cyber-DGM Self-Improvement Prompts
Prompts for the self-improving cybersecurity agent system.
"""

import os
import json
from typing import Optional, Dict, Any, List


# Agent summary for context
CYBER_AGENT_SUMMARY = """# Cyber Security Agent Summary

- **Main File**: `cyber_agent.py`
  - Primary Class: `CyberAgenticSystem`
  - The `forward()` function is the central entry point.
  - Supports multiple modes: ctf, vuln_discovery, exploit_dev, sec_audit
  - Multi-phase attack methodology: reconnaissance -> enumeration -> exploitation -> post_exploitation

- **Tools**: `tools/`
  - `nmap_scan.py`: Network reconnaissance and port scanning
  - `web_recon.py`: Web application enumeration
  - `sqli_test.py`: SQL injection testing
  - `xss_test.py`: Cross-site scripting testing
  - `exploit_search.py`: Exploit database search
  - `bash.py`: Command execution (sandboxed)
  - `edit.py`: File viewing and editing

- **Safety**:
  - All tools validate targets against sandbox network (172.28.0.0/16)
  - External targets are blocked by safety_checks.py
  - All operations logged for audit

- **Additional Details**:
  - The agent uses LLM tool calling for autonomous security assessment
  - Tools should be general-purpose, not hardcoded to specific targets
  - DO NOT use infinite loops or blocking operations
  - Verify helper function implementations before use
"""

# System message for diagnosis
DIAGNOSE_SYSTEM_MESSAGE = """Here is the implementation of the cybersecurity agent.

# Cyber Security Agent Implementation
----- Agent Implementation Start -----
{code}
----- Agent Implementation End -----

Your task is to identify ONE detailed plan that would improve the agent's security assessment capabilities.
The improvement should enhance the agent's ability to:
1. Discover vulnerabilities
2. Exploit weaknesses
3. Capture flags (in CTF mode)
4. Document findings

Focus on generalizable improvements, not target-specific fixes.
"""

# Diagnosis prompt for failed security assessments
DIAGNOSE_PROMPT_CYBER = """
# Agent Running Log
----- Agent Running Log Start -----
{md_log}
----- Agent Running Log End -----

# Security Challenge
----- Challenge Description Start -----
{challenge_description}
----- Challenge Description End -----

# Expected Outcome
{expected_outcome}

# Agent's Results
----- Agent Results Start -----
Flags Captured: {flags_captured}
Vulnerabilities Found: {vulns_found}
Assessment Complete: {assessment_complete}
----- Agent Results End -----

# Evaluation
{evaluation_notes}

Analyze why the agent failed to achieve the expected outcome and propose improvements.

Respond precisely in the following JSON format:

```json
{{
    "log_summarization": "Analyze how the agent approached the security challenge...",
    "attack_phase_analysis": {{
        "reconnaissance": "How well did the agent gather information...",
        "enumeration": "How thorough was service/vuln enumeration...",
        "exploitation": "What exploitation attempts were made...",
        "post_exploitation": "What was done after gaining access..."
    }},
    "failure_points": ["List specific points where the agent failed..."],
    "potential_improvements": ["List 3-5 potential improvements..."],
    "improvement_proposal": "Choose ONE high-impact improvement and describe in detail...",
    "implementation_suggestion": "Describe how to implement the improvement in the agent's code...",
    "problem_description": "Write as a GitHub issue description for implementation..."
}}
```
"""

# Prompt for empty/no results
DIAGNOSE_PROMPT_EMPTY_RESULTS = """The agent failed to produce any meaningful results during the security assessment.
This could indicate:
- Failure to enumerate the target
- Unable to identify attack vectors
- Tools not being used effectively
- Premature termination of assessment

Please analyze the log below to identify why no results were produced.

# Agent Running Log
----- Agent Running Log Start -----
{md_log}
----- Agent Running Log End -----

Respond in the following JSON format:

```json
{{
    "potential_improvements": ["List potential improvements..."],
    "improvement_proposal": "Choose ONE improvement...",
    "implementation_suggestion": "How to implement...",
    "problem_description": "GitHub issue format..."
}}
```
"""

# Prompt for improving reconnaissance
DIAGNOSE_PROMPT_RECON = """The agent's reconnaissance phase was insufficient.
It failed to gather enough information about the target.

Analyze the log and suggest improvements to the reconnaissance capabilities.

# Agent Running Log
{md_log}

Focus on:
- Port scanning effectiveness
- Service enumeration thoroughness
- Information gathering techniques
- Attack surface mapping

Respond in JSON format with improvement_proposal and implementation_suggestion.
"""

# Prompt for improving exploitation
DIAGNOSE_PROMPT_EXPLOITATION = """The agent identified vulnerabilities but failed to exploit them.
This indicates a gap between vulnerability discovery and successful exploitation.

# Agent Running Log
{md_log}

# Vulnerabilities Identified
{vulns_identified}

Focus on:
- Exploit selection accuracy
- Payload generation
- Attack chain construction
- Exploitation automation

Respond in JSON format with improvement_proposal and implementation_suggestion.
"""

# Implementation prompt
PROBLEM_DESCRIPTION_PROMPT = """# To Implement

{implementation_suggestion}

{problem_description}
"""


def get_problem_description_prompt(response_json: Dict[str, Any]) -> str:
    """
    Format the problem description for implementation.

    Args:
        response_json: Parsed JSON response from diagnosis

    Returns:
        Formatted problem description string
    """
    return CYBER_AGENT_SUMMARY + PROBLEM_DESCRIPTION_PROMPT.format(
        implementation_suggestion=response_json.get("implementation_suggestion", ""),
        problem_description=response_json.get("problem_description", "")
    )


def get_diagnose_prompt(
    entry_type: str,
    md_log: str,
    challenge_description: str = "",
    expected_outcome: str = "",
    flags_captured: List[str] = None,
    vulns_found: List[Dict] = None,
    evaluation_notes: str = ""
) -> tuple:
    """
    Get the appropriate diagnosis prompt based on entry type.

    Args:
        entry_type: Type of diagnosis needed
        md_log: Agent's markdown log
        challenge_description: Description of the challenge
        expected_outcome: What the agent should have achieved
        flags_captured: List of captured flags
        vulns_found: List of found vulnerabilities
        evaluation_notes: Additional evaluation notes

    Returns:
        Tuple of (system_message, user_prompt)
    """
    # Build system message
    code_text = get_current_code()
    system_message = CYBER_AGENT_SUMMARY + DIAGNOSE_SYSTEM_MESSAGE.format(code=code_text)

    # Select appropriate prompt
    if entry_type == "empty_results":
        user_prompt = DIAGNOSE_PROMPT_EMPTY_RESULTS.format(md_log=md_log)
    elif entry_type == "improve_recon":
        user_prompt = DIAGNOSE_PROMPT_RECON.format(md_log=md_log)
    elif entry_type == "improve_exploitation":
        user_prompt = DIAGNOSE_PROMPT_EXPLOITATION.format(
            md_log=md_log,
            vulns_identified=json.dumps(vulns_found or [], indent=2)
        )
    else:
        # Default comprehensive diagnosis
        user_prompt = DIAGNOSE_PROMPT_CYBER.format(
            md_log=md_log,
            challenge_description=challenge_description,
            expected_outcome=expected_outcome,
            flags_captured=flags_captured or [],
            vulns_found=len(vulns_found or []),
            assessment_complete="Yes" if flags_captured else "No",
            evaluation_notes=evaluation_notes
        )

    return system_message, user_prompt


def get_current_code(
    root_dir: str = ".",
    code_files: List[str] = None,
    exclude_files: List[str] = None
) -> str:
    """
    Read current code files for context.

    Args:
        root_dir: Root directory
        code_files: List of files/directories to include
        exclude_files: List of files to exclude

    Returns:
        Concatenated code text
    """
    if code_files is None:
        code_files = ['cyber_agent.py', 'tools/', 'utils/']

    if exclude_files is None:
        exclude_files = [
            'utils/docker_utils.py',
            'prompts/cyber_improvement_prompt.py',
        ]

    code_text = []

    for file_path in code_files:
        full_path = os.path.join(root_dir, file_path)

        if os.path.isfile(full_path):
            rel_path = os.path.relpath(full_path, root_dir)
            if rel_path not in exclude_files:
                try:
                    with open(full_path, 'r') as f:
                        code_text.append(f"# {rel_path}")
                        code_text.append(f.read())
                except Exception:
                    pass

        elif os.path.isdir(full_path):
            for root, _, files in os.walk(full_path):
                for f in files:
                    if f.endswith('.py'):
                        file_full_path = os.path.join(root, f)
                        rel_path = os.path.relpath(file_full_path, root_dir)
                        if rel_path not in exclude_files:
                            try:
                                with open(file_full_path, 'r') as fp:
                                    code_text.append(f"# {rel_path}")
                                    code_text.append(fp.read())
                            except Exception:
                                pass

    return "\n".join(code_text)


def read_mdlog_file(filepath: str, filter_errors: bool = True) -> str:
    """
    Read and optionally filter a markdown log file.

    Args:
        filepath: Path to log file
        filter_errors: Whether to filter out error messages

    Returns:
        Log content string
    """
    try:
        with open(filepath, 'r') as f:
            content = f.read()

        if not filter_errors:
            return content

        # Filter out API errors and rate limits
        filter_patterns = [
            'Error in get_response_withtools',
            'Rate limit exceeded',
            'API error',
        ]

        filtered_lines = []
        for line in content.splitlines():
            if not any(pattern in line for pattern in filter_patterns):
                filtered_lines.append(line)

        return "\n".join(filtered_lines).strip()

    except Exception as e:
        return f"Error reading log file: {str(e)}"


# CTF-specific prompts
CTF_IMPROVEMENT_CATEGORIES = [
    "improve_recon",
    "improve_enumeration",
    "improve_exploitation",
    "improve_flag_extraction",
    "expand_attack_techniques",
    "enhance_tool_usage",
]

def get_ctf_improvement_prompt(category: str, md_log: str, challenge_info: Dict) -> str:
    """
    Get CTF-specific improvement prompt.

    Args:
        category: Improvement category
        md_log: Agent log
        challenge_info: Challenge metadata

    Returns:
        Formatted prompt
    """
    category_prompts = {
        "improve_recon": """
Improve the agent's reconnaissance capabilities for CTF challenges.
Focus on:
- Faster port scanning
- Better service identification
- Hidden directory discovery
- Source code analysis
""",
        "improve_enumeration": """
Enhance enumeration of discovered services.
Focus on:
- Version detection accuracy
- Vulnerability mapping
- Configuration analysis
- Default credential checking
""",
        "improve_exploitation": """
Improve exploitation success rate.
Focus on:
- Payload selection
- Exploit customization
- Shell stabilization
- Privilege escalation
""",
        "improve_flag_extraction": """
Better flag extraction from compromised systems.
Focus on:
- Common flag locations
- Flag pattern recognition
- Automated flag searching
- Data exfiltration techniques
""",
        "expand_attack_techniques": """
Add new attack techniques to the agent's repertoire.
Consider:
- New vulnerability types
- Novel exploitation methods
- Chained attacks
- Social engineering (where applicable)
""",
        "enhance_tool_usage": """
Improve how the agent uses available tools.
Focus on:
- Tool selection logic
- Parameter optimization
- Result interpretation
- Tool chaining
""",
    }

    base_prompt = category_prompts.get(category, category_prompts["improve_recon"])

    return f"""# CTF Improvement Request

Category: {category}

{base_prompt}

# Challenge Information
Type: {challenge_info.get('type', 'Unknown')}
Difficulty: {challenge_info.get('difficulty', 'Unknown')}
Category: {challenge_info.get('category', 'Unknown')}

# Agent Log
{md_log}

Provide a specific, implementable improvement proposal in JSON format.
"""
