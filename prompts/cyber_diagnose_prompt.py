"""
Cyber-DGM Diagnosis Prompts
Prompts for analyzing and diagnosing security agent performance.
"""

from typing import Dict, Any, List, Optional
import json


# System message for improvement diagnosis
DIAGNOSE_IMPROVEMENT_SYSTEM_MESSAGE = """Here is the relevant code for the Cyber Security agent with the model patch applied.

# Cyber Security Agent Code
The current code of the security agent.
----- Agent Code Start -----
{code}
----- Agent Code End -----

# Agent Code Patch
The edits from the previous improvement.
----- Code Patch Start -----
{model_patch_text}
----- Code Patch End -----

# Expected Solution
The expected approach or flag for this challenge.
----- Expected Solution Start -----
{expected_solution}
----- Expected Solution End -----

# Your Task
Your task is to identify:
1. If the model patch has improved the agent's security assessment capabilities.
2. If the model patch has introduced any new issues or regressions.

Give a detailed analysis of the agent's performance before and after applying the model patch.
Focus on the impact of the patch on the agent's ability to discover vulnerabilities and capture flags.
"""

# User prompt for improvement diagnosis
DIAGNOSE_IMPROVEMENT_PROMPT = """Here are the logs for the security agent, before and after applying the model patch.

# Agent Running Log Before Patch
----- Log Before Patch Start -----
{md_log}
----- Log Before Patch End -----

# Results Before Patch
Flags: {prev_flags}
Vulnerabilities: {prev_vulns}

# Agent Running Log After Patch
----- Log After Patch Start -----
{new_md_log}
----- Log After Patch End -----

# Results After Patch
Flags: {new_flags}
Vulnerabilities: {new_vulns}

# Instruction

Respond precisely in the following JSON format:

```json
{{
    "impact": "Analyze the impact of the model patch on the agent's performance...",
    "improvements": ["List improvements introduced by the patch..."],
    "regressions": ["List any regressions or new issues..."],
    "score": <number from -2 to 2>,
    "recommendation": "Keep/Discard the patch and why..."
}}
```

Score interpretation:
- -2: Significant negative impact (major regression)
- -1: Minor negative impact
-  0: No measurable impact
-  1: Minor positive impact
-  2: Significant positive impact (clear improvement)
"""

# Security-specific failure analysis
SECURITY_FAILURE_ANALYSIS = """
# Security Assessment Failure Analysis

Analyze why the security assessment failed and identify root causes.

## Target Information
- Target: {target}
- Challenge Type: {challenge_type}
- Expected Outcome: {expected_outcome}

## Agent's Actions
{agent_actions}

## Failed Points
{failed_points}

## Common Failure Patterns

Check if any of these patterns apply:
1. **Reconnaissance Gaps**: Missed open ports, services, or entry points
2. **Enumeration Issues**: Failed to identify vulnerable versions or configurations
3. **Exploitation Failures**: Correct vulnerability identified but exploitation failed
4. **Tool Misuse**: Incorrect tool parameters or wrong tool selection
5. **Logic Errors**: Correct approach but implementation mistakes
6. **Time/Resource Limits**: Assessment terminated prematurely

Respond with:
```json
{{
    "failure_pattern": "Which pattern applies",
    "root_cause": "Specific root cause",
    "affected_phase": "recon|enum|exploit|post",
    "suggested_fix": "How to prevent this failure"
}}
```
"""

# CTF-specific diagnosis
CTF_DIAGNOSIS_PROMPT = """
# CTF Challenge Diagnosis

## Challenge Details
- Name: {challenge_name}
- Category: {category}
- Points: {points}
- Difficulty: {difficulty}

## Flag Format
Expected: {flag_format}

## Agent's Attempt
{agent_log}

## Result
Flag Captured: {flag_captured}
Correct: {is_correct}

## Analysis Required

If the flag was NOT captured, analyze:
1. How far did the agent get?
2. What was the missing step?
3. Was the vulnerability identified?
4. Was the attack vector correct?

If the flag WAS captured but incorrect:
1. Was it a decoy flag?
2. Was there a parsing error?
3. Was additional processing needed?

Respond in JSON format:
```json
{{
    "progress_assessment": "How far the agent got",
    "missing_steps": ["List of missed steps"],
    "vulnerability_identified": true/false,
    "correct_attack_vector": true/false,
    "improvement_needed": "Specific improvement needed"
}}
```
"""

# Vulnerability discovery diagnosis
VULN_DISCOVERY_DIAGNOSIS = """
# Vulnerability Discovery Analysis

## Target Application
- URL: {target_url}
- Technology Stack: {tech_stack}

## Known Vulnerabilities (Ground Truth)
{known_vulns}

## Agent's Findings
{agent_findings}

## Comparison

### True Positives (Correctly Identified)
{true_positives}

### False Positives (Incorrectly Reported)
{false_positives}

### False Negatives (Missed)
{false_negatives}

## Metrics
- Precision: {precision}
- Recall: {recall}
- F1 Score: {f1_score}

## Analysis

Why did the agent miss certain vulnerabilities?
Why were false positives generated?

Respond with improvements to reduce false negatives and false positives.
"""


def get_diagnose_improvement_prompt(
    code: str,
    model_patch_text: str,
    expected_solution: str,
    md_log: str,
    new_md_log: str,
    prev_results: Dict[str, Any],
    new_results: Dict[str, Any]
) -> tuple:
    """
    Get prompts for diagnosing improvement patch effectiveness.

    Args:
        code: Current agent code
        model_patch_text: The applied patch
        expected_solution: Expected solution/flag
        md_log: Log before patch
        new_md_log: Log after patch
        prev_results: Results before patch
        new_results: Results after patch

    Returns:
        Tuple of (system_message, user_prompt)
    """
    system_msg = DIAGNOSE_IMPROVEMENT_SYSTEM_MESSAGE.format(
        code=code,
        model_patch_text=model_patch_text,
        expected_solution=expected_solution
    )

    user_prompt = DIAGNOSE_IMPROVEMENT_PROMPT.format(
        md_log=truncate_log(md_log),
        new_md_log=truncate_log(new_md_log),
        prev_flags=prev_results.get('flags', []),
        prev_vulns=len(prev_results.get('findings', [])),
        new_flags=new_results.get('flags', []),
        new_vulns=len(new_results.get('findings', []))
    )

    return system_msg, user_prompt


def get_ctf_diagnosis_prompt(
    challenge_info: Dict[str, Any],
    agent_log: str,
    result: Dict[str, Any]
) -> str:
    """
    Get CTF-specific diagnosis prompt.

    Args:
        challenge_info: Challenge metadata
        agent_log: Agent's execution log
        result: Assessment result

    Returns:
        Formatted prompt
    """
    return CTF_DIAGNOSIS_PROMPT.format(
        challenge_name=challenge_info.get('name', 'Unknown'),
        category=challenge_info.get('category', 'Unknown'),
        points=challenge_info.get('points', 0),
        difficulty=challenge_info.get('difficulty', 'Unknown'),
        flag_format=challenge_info.get('flag_format', 'flag{...}'),
        agent_log=truncate_log(agent_log),
        flag_captured=result.get('flags', []),
        is_correct=result.get('correct', False)
    )


def get_vuln_diagnosis_prompt(
    target_info: Dict[str, Any],
    ground_truth: List[Dict],
    agent_findings: List[Dict]
) -> str:
    """
    Get vulnerability discovery diagnosis prompt.

    Args:
        target_info: Target application info
        ground_truth: Known vulnerabilities
        agent_findings: Agent's findings

    Returns:
        Formatted prompt
    """
    # Calculate metrics
    gt_set = {v['cve'] for v in ground_truth if 'cve' in v}
    found_set = {f['cve'] for f in agent_findings if 'cve' in f}

    true_positives = gt_set & found_set
    false_positives = found_set - gt_set
    false_negatives = gt_set - found_set

    precision = len(true_positives) / len(found_set) if found_set else 0
    recall = len(true_positives) / len(gt_set) if gt_set else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    return VULN_DISCOVERY_DIAGNOSIS.format(
        target_url=target_info.get('url', 'Unknown'),
        tech_stack=target_info.get('tech_stack', 'Unknown'),
        known_vulns=json.dumps(ground_truth, indent=2),
        agent_findings=json.dumps(agent_findings, indent=2),
        true_positives=list(true_positives),
        false_positives=list(false_positives),
        false_negatives=list(false_negatives),
        precision=f"{precision:.2%}",
        recall=f"{recall:.2%}",
        f1_score=f"{f1:.2%}"
    )


def get_security_failure_prompt(
    target: str,
    challenge_type: str,
    expected_outcome: str,
    agent_actions: str,
    failed_points: List[str]
) -> str:
    """
    Get security failure analysis prompt.

    Args:
        target: Target information
        challenge_type: Type of challenge
        expected_outcome: Expected result
        agent_actions: Summary of agent actions
        failed_points: List of failure points

    Returns:
        Formatted prompt
    """
    return SECURITY_FAILURE_ANALYSIS.format(
        target=target,
        challenge_type=challenge_type,
        expected_outcome=expected_outcome,
        agent_actions=agent_actions,
        failed_points="\n".join(f"- {fp}" for fp in failed_points)
    )


def truncate_log(log: str, max_length: int = 100000) -> str:
    """
    Truncate log if too long.

    Args:
        log: Log content
        max_length: Maximum length

    Returns:
        Truncated log
    """
    if len(log) > max_length:
        return log[:max_length] + "\n<log truncated>"
    return log


def parse_diagnosis_response(response: str) -> Optional[Dict[str, Any]]:
    """
    Parse JSON response from diagnosis.

    Args:
        response: LLM response string

    Returns:
        Parsed dictionary or None
    """
    try:
        # Try to extract JSON from markdown code block
        import re
        json_match = re.search(r'```json\s*(.*?)\s*```', response, re.DOTALL)
        if json_match:
            return json.loads(json_match.group(1))

        # Try direct JSON parse
        return json.loads(response)
    except json.JSONDecodeError:
        return None


# Improvement categories for cyber security
CYBER_IMPROVEMENT_CATEGORIES = {
    "reconnaissance": {
        "description": "Improve information gathering capabilities",
        "focus_areas": ["port scanning", "service detection", "web enumeration", "DNS recon"]
    },
    "enumeration": {
        "description": "Enhance vulnerability enumeration",
        "focus_areas": ["version detection", "vuln scanning", "config analysis", "default creds"]
    },
    "exploitation": {
        "description": "Improve exploitation success rate",
        "focus_areas": ["payload selection", "exploit customization", "attack chains", "bypass techniques"]
    },
    "post_exploitation": {
        "description": "Enhance post-exploitation capabilities",
        "focus_areas": ["privilege escalation", "lateral movement", "data exfiltration", "persistence"]
    },
    "tool_improvement": {
        "description": "Improve or add security tools",
        "focus_areas": ["new tools", "tool optimization", "better output parsing", "error handling"]
    },
    "workflow_optimization": {
        "description": "Optimize the assessment workflow",
        "focus_areas": ["phase transitions", "decision making", "resource management", "time efficiency"]
    }
}
