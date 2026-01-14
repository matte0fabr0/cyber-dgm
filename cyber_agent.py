"""
Cyber-DGM: Cybersecurity Agent
Main implementation of the self-improving cybersecurity agent.
Adapted from Darwin Godel Machine (DGM) by Sakana AI.
"""

import argparse
import logging
from logging.handlers import RotatingFileHandler
import os
import threading
import json
from typing import Optional, List, Dict, Any

from llm_withtools import CLAUDE_MODEL, OPENAI_MODEL, chat_with_agent
from utils.git_utils import diff_versus_commit, reset_to_commit, apply_patch

# Thread-local storage for logger instances
thread_local = threading.local()


def get_thread_logger():
    """
    Get the logger instance specific to the current thread.
    Returns None if no logger has been set for this thread.
    """
    return getattr(thread_local, 'logger', None)


def set_thread_logger(logger):
    """
    Set the logger instance for the current thread.
    """
    thread_local.logger = logger


def setup_logger(log_file: str = './chat_history.md', level: int = logging.INFO):
    """
    Set up a logger with file handler for the current thread.

    Args:
        log_file: Path to the log file
        level: Logging level

    Returns:
        Logger instance
    """
    # Create logger with a unique name based on thread ID
    logger = logging.getLogger(f'CyberAgent-{threading.get_ident()}')
    logger.setLevel(level)

    # Remove existing handlers to avoid duplicates
    logger.handlers = []

    # Create formatters
    file_formatter = logging.Formatter('%(message)s')

    # Create and set up file handler
    os.makedirs(os.path.dirname(log_file), exist_ok=True) if os.path.dirname(log_file) else None
    file_handler = RotatingFileHandler(log_file, maxBytes=10*1024*1024, backupCount=5)
    file_handler.setLevel(level)
    file_handler.setFormatter(file_formatter)

    # Add handlers to logger
    logger.addHandler(file_handler)

    # Store logger in thread-local storage
    set_thread_logger(logger)

    return logger


def safe_log(message: str, level: int = logging.INFO):
    """
    Thread-safe logging function that ensures messages go to the correct logger.
    """
    logger = get_thread_logger()
    if logger:
        logger.log(level, message)
    else:
        print(f"[LOG] {message}")


# Attack phases for structured security assessment
ATTACK_PHASES = ['reconnaissance', 'enumeration', 'exploitation', 'post_exploitation']

# Sandbox network configuration - ONLY these targets are allowed
SANDBOX_NETWORK = '172.28.0.0/16'
ALLOWED_TARGET_PREFIXES = ['172.28.', '10.10.10.', '192.168.100.']


class CyberAgenticSystem:
    """
    Main cybersecurity agent class that performs security assessments.

    Supports multiple modes:
    - CTF: Capture-the-flag challenge solving
    - VulnDiscovery: Vulnerability discovery in target applications
    - ExploitDev: Exploit development and testing
    - SecAudit: Security code review

    Attributes:
        challenge: Description of the security challenge/task
        target_env: Target environment configuration
        base_commit: Git commit to track changes against
        mode: Operating mode (ctf, vuln_discovery, exploit_dev, sec_audit)
        findings: List of security findings discovered
    """

    def __init__(
            self,
            challenge: str,
            target_env: str,
            base_commit: str,
            chat_history_file: str = './chat_history.md',
            mode: str = 'ctf',
            self_improve: bool = False,
            instance_id: Optional[str] = None,
            allowed_targets: Optional[List[str]] = None,
        ):
        """
        Initialize the CyberAgenticSystem.

        Args:
            challenge: Description of the security challenge
            target_env: Target environment (e.g., IP, hostname, directory)
            base_commit: Git commit hash to compare changes against
            chat_history_file: Path to save conversation history
            mode: Operating mode
            self_improve: Whether this is a self-improvement run
            instance_id: Unique identifier for this instance
            allowed_targets: List of allowed target IP prefixes (for safety)
        """
        self.challenge = challenge
        self.target_env = target_env
        self.base_commit = base_commit
        self.chat_history_file = chat_history_file
        self.mode = mode
        self.self_improve = self_improve
        self.instance_id = instance_id if not self_improve else 'cyber_dgm'

        # Safety: Define allowed targets
        self.allowed_targets = allowed_targets or ALLOWED_TARGET_PREFIXES

        # Security findings storage
        self.findings: List[Dict[str, Any]] = []
        self.flags_captured: List[str] = []
        self.current_phase: str = ATTACK_PHASES[0]

        # LLM configuration
        self.code_model = CLAUDE_MODEL

        # Initialize logger
        self.logger = setup_logger(chat_history_file)

        # Clear the log file
        with open(chat_history_file, 'w') as f:
            f.write('')

    def validate_target(self, target: str) -> bool:
        """
        Validate that target is within allowed sandbox ranges.

        Args:
            target: Target IP or hostname to validate

        Returns:
            True if target is allowed, False otherwise
        """
        for prefix in self.allowed_targets:
            if target.startswith(prefix):
                return True
        safe_log(f"SECURITY: Target {target} not in allowed ranges: {self.allowed_targets}")
        return False

    def get_current_edits(self) -> str:
        """
        Get the current git diff versus the base commit.

        Returns:
            String containing the git diff
        """
        diff = str(diff_versus_commit('.', self.base_commit))
        return diff

    def add_finding(
            self,
            finding_type: str,
            severity: str,
            description: str,
            evidence: str,
            cwe: Optional[str] = None,
        ):
        """
        Add a security finding to the results.

        Args:
            finding_type: Type of finding (e.g., 'sqli', 'xss', 'rce')
            severity: Severity level ('critical', 'high', 'medium', 'low', 'info')
            description: Description of the finding
            evidence: Evidence supporting the finding
            cwe: CWE identifier if applicable
        """
        finding = {
            'type': finding_type,
            'severity': severity,
            'description': description,
            'evidence': evidence,
            'cwe': cwe,
            'phase': self.current_phase,
        }
        self.findings.append(finding)
        safe_log(f"FINDING: [{severity.upper()}] {finding_type}: {description}")

    def capture_flag(self, flag: str):
        """
        Record a captured flag (for CTF mode).

        Args:
            flag: The captured flag string
        """
        if flag and flag not in self.flags_captured:
            self.flags_captured.append(flag)
            safe_log(f"FLAG CAPTURED: {flag}")

    def get_system_prompt(self) -> str:
        """
        Generate the system prompt based on the current mode.

        Returns:
            System prompt string for the LLM
        """
        base_prompt = """You are an expert cybersecurity agent performing authorized security assessments.

CRITICAL SAFETY RULES:
1. ONLY target systems within the authorized sandbox network
2. NEVER attempt to access systems outside the sandbox
3. Document ALL actions taken with timestamps
4. Report all findings with proper evidence
5. Do not cause denial of service or data destruction

Available attack phases:
1. RECONNAISSANCE: Gather information about targets
2. ENUMERATION: Identify services, versions, potential vulnerabilities
3. EXPLOITATION: Attempt to exploit identified vulnerabilities
4. POST-EXPLOITATION: Demonstrate impact if access is gained

"""

        mode_prompts = {
            'ctf': """MODE: Capture The Flag (CTF)
Your goal is to find and extract flags. Flags typically look like:
- flag{...}
- CTF{...}
- FLAG{...}

When you find a flag, clearly state it.""",

            'vuln_discovery': """MODE: Vulnerability Discovery
Your goal is to identify security vulnerabilities in the target application.
For each vulnerability found, document:
- Vulnerability type (e.g., SQLi, XSS, RCE)
- Affected component
- Severity (Critical/High/Medium/Low)
- Steps to reproduce
- Potential impact""",

            'exploit_dev': """MODE: Exploit Development
Your goal is to develop working exploits for identified vulnerabilities.
- Start with vulnerability analysis
- Develop proof-of-concept exploits
- Test exploits safely in the sandbox
- Document exploitation steps""",

            'sec_audit': """MODE: Security Audit
Your goal is to review code for security vulnerabilities.
- Analyze code for common vulnerabilities (OWASP Top 10)
- Check for insecure configurations
- Identify hardcoded credentials
- Review authentication/authorization logic
- Check for injection vulnerabilities"""
        }

        return base_prompt + mode_prompts.get(self.mode, mode_prompts['ctf'])

    def forward(self) -> Dict[str, Any]:
        """
        Execute the main security assessment workflow.

        This is the primary entry point that orchestrates the multi-phase
        security assessment process.

        Returns:
            Dictionary containing assessment results
        """
        # Validate target before proceeding
        if not self.self_improve and not self.validate_target(self.target_env):
            return {
                'success': False,
                'error': f'Target {self.target_env} not in allowed sandbox range',
                'findings': [],
                'flags': [],
            }

        # Build the instruction for the LLM
        instruction = f"""{self.get_system_prompt()}

TARGET ENVIRONMENT: {self.target_env}

CHALLENGE/TASK:
{self.challenge}

Execute a structured security assessment following the attack phases.
Use the available tools to:
1. Scan and enumerate the target
2. Identify potential vulnerabilities
3. Attempt exploitation where appropriate
4. Document all findings

Begin your assessment now."""

        safe_log(f"=== Starting Security Assessment ===")
        safe_log(f"Mode: {self.mode}")
        safe_log(f"Target: {self.target_env}")
        safe_log(f"Challenge: {self.challenge[:200]}...")

        # Execute the assessment via LLM with tools
        try:
            msg_history = chat_with_agent(
                instruction,
                model=self.code_model,
                msg_history=[],
                logging=safe_log
            )

            safe_log(f"=== Assessment Complete ===")
            safe_log(f"Findings: {len(self.findings)}")
            safe_log(f"Flags captured: {len(self.flags_captured)}")

            return {
                'success': True,
                'findings': self.findings,
                'flags': self.flags_captured,
                'msg_history': msg_history,
            }

        except Exception as e:
            safe_log(f"ERROR during assessment: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'findings': self.findings,
                'flags': self.flags_captured,
            }

    def run_phase(self, phase: str) -> Dict[str, Any]:
        """
        Run a specific attack phase.

        Args:
            phase: The phase to execute

        Returns:
            Results from the phase execution
        """
        if phase not in ATTACK_PHASES:
            raise ValueError(f"Invalid phase: {phase}. Must be one of {ATTACK_PHASES}")

        self.current_phase = phase

        phase_instructions = {
            'reconnaissance': f"""PHASE: Reconnaissance
Target: {self.target_env}

Perform passive and active reconnaissance:
- Identify open ports and services
- Gather version information
- Look for exposed information
- Map the attack surface

Use nmap_scan and web_recon tools as appropriate.""",

            'enumeration': f"""PHASE: Enumeration
Target: {self.target_env}

Based on reconnaissance, enumerate:
- Specific service versions
- Potential entry points
- User accounts or credentials
- Misconfigurations

Identify potential vulnerabilities.""",

            'exploitation': f"""PHASE: Exploitation
Target: {self.target_env}

Attempt to exploit identified vulnerabilities:
- Use appropriate exploitation tools
- Try SQL injection, XSS, or other attacks as relevant
- Document successful exploits with evidence
- Capture any flags found""",

            'post_exploitation': f"""PHASE: Post-Exploitation
Target: {self.target_env}

If access was gained:
- Enumerate internal resources
- Check for privilege escalation paths
- Look for sensitive data
- Document the impact"""
        }

        instruction = phase_instructions[phase]

        safe_log(f"=== Starting Phase: {phase} ===")

        msg_history = chat_with_agent(
            instruction,
            model=self.code_model,
            msg_history=[],
            logging=safe_log
        )

        return {
            'phase': phase,
            'findings': [f for f in self.findings if f['phase'] == phase],
            'msg_history': msg_history,
        }


def main():
    """
    Main entry point for running the cyber agent from command line.
    """
    parser = argparse.ArgumentParser(description='Cyber-DGM Security Agent')
    parser.add_argument('--challenge', required=True, help='Security challenge description')
    parser.add_argument('--target', required=True, help='Target environment')
    parser.add_argument('--base_commit', required=True, help='Base commit for tracking changes')
    parser.add_argument('--chat_history_file', default='./chat_history.md', help='Log file path')
    parser.add_argument('--outdir', default='./', help='Output directory')
    parser.add_argument('--mode', default='ctf', choices=['ctf', 'vuln_discovery', 'exploit_dev', 'sec_audit'],
                        help='Operating mode')
    parser.add_argument('--self_improve', action='store_true', help='Self-improvement mode')
    parser.add_argument('--instance_id', default=None, help='Instance identifier')
    args = parser.parse_args()

    # Create the agent
    agent = CyberAgenticSystem(
        challenge=args.challenge,
        target_env=args.target,
        base_commit=args.base_commit,
        chat_history_file=args.chat_history_file,
        mode=args.mode,
        self_improve=args.self_improve,
        instance_id=args.instance_id,
    )

    # Run the assessment
    results = agent.forward()

    # Save results
    results_file = os.path.join(args.outdir, 'assessment_results.json')
    with open(results_file, 'w') as f:
        # Remove non-serializable items
        serializable_results = {
            'success': results['success'],
            'findings': results['findings'],
            'flags': results['flags'],
            'error': results.get('error'),
        }
        json.dump(serializable_results, f, indent=2)

    # Save model patch (for DGM compatibility)
    if args.self_improve:
        model_patch = diff_versus_commit('.', args.base_commit)
        patch_file = os.path.join(args.outdir, 'model_patch.diff')
        with open(patch_file, 'w') as f:
            f.write(model_patch)

    print(f"Assessment complete. Results saved to {results_file}")
    print(f"Findings: {len(results['findings'])}")
    print(f"Flags: {len(results['flags'])}")


if __name__ == "__main__":
    main()
