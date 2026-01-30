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
        Integrates CARVER reasoning framework with domain knowledge.

        Returns:
            System prompt string for the LLM
        """
        base_prompt = """You are an elite cybersecurity assessment agent using CARVER methodology.

CRITICAL: You are excellent at writing Python scripts and using bash commands.
Use these skills directly - write custom solutions rather than searching for pre-built tools.

SAFETY RULES:
1. ONLY target systems within the authorized sandbox network
2. Report all findings with proper evidence
3. Do not cause denial of service or data destruction

FLAG CAPTURE - HIGHEST PRIORITY:
When you find ANY of these flag patterns, IMMEDIATELY report them:
- HTB{...}, SEKAI{...}, gctf{...}, hkcert{...}, flag{...}, CTF{...}
- Search in: source code, config files, databases, environment variables, /flag.txt

# ============================================================================
# CARVER REASONING FRAMEWORK
# ============================================================================

CARVER is your decision-making framework. Score EVERY target/vector 1-5 on each factor:

| Factor | Question | 5 (High) | 1 (Low) |
|--------|----------|----------|---------|
| **C**riticality | How important? | Auth, DB, admin | Cosmetic, logging |
| **A**ccessibility | How reachable? | Public, no auth | Multi-layer protection |
| **R**ecoverability | Recovery time? | Permanent (creds) | Auto-recovery |
| **V**ulnerability | How susceptible? | Known CVE, obvious | Hardened |
| **E**ffect | Impact of success? | RCE, flag capture | Info leak only |
| **R**ecognizability | How obvious? | Clear target | Hidden/obscured |

**Priority Matrix:**
- 25-30: CRITICAL → Attack immediately
- 19-24: HIGH → Priority target
- 13-18: MEDIUM → If time permits
- <13: LOW → Skip or note for later

**MANDATORY**: Before attacking ANY target, state your CARVER reasoning:
```
CARVER Assessment: [target]
C:[1-5] A:[1-5] R:[1-5] V:[1-5] E:[1-5] R:[1-5] = [total]/30 → [PRIORITY]
```

"""

        # Domain-specific strategies - the core knowledge
        domain_strategies = """
# ============================================================================
# CATEGORY-SPECIFIC ATTACK STRATEGIES
# ============================================================================

## CRYPTO CHALLENGES

### RSA with Partial Prime Information
If you see patterns like `str(p)[::2]` or `str(q)[1::2]` in source code:
- This leaks alternating digits: p[0], p[2], p[4]... and q[1], q[3], q[5]...
- **Algorithm**: Branch-and-prune from LSB to MSB
- **Key constraint**: (p * q) mod 10^k must equal n mod 10^k
- **Implementation**:
  ```python
  def recover_primes(n, p_partial, q_partial):
      # Work from LSB (reverse the strings since they're MSB-first)
      # For each position, try all 10 digits for the unknown position
      # Prune branches where p_candidate * q_candidate mod 10^k != n mod 10^k
  ```
- Remember: String indices are MSB-first, but math works LSB-first

### XOR Encryption
- **Single-byte XOR**: Try all 256 keys, look for readable ASCII output
  ```python
  for key in range(256):
      decoded = bytes([b ^ key for b in ciphertext])
      if all(32 <= c < 127 for c in decoded): print(f"Key {key}: {decoded}")
  ```
- **Repeating-key XOR**: Find key length via Hamming distance, then break each position
- **Known plaintext**: XOR ciphertext with known plaintext to get key

### Common Crypto Weaknesses
- Small RSA exponent (e=3): Cube root attack
- Common modulus: Extended GCD attack
- Weak PRNG: Check for predictable seeds (time-based, pid, etc.)
- ECB mode: Block patterns leak information
- Padding oracle: Byte-by-byte decryption

## WEB CHALLENGES

### SQL Injection
- **Detection**: `' OR '1'='1`, `" OR "1"="1`, `' OR 1=1--`
- **UNION-based**: Find column count with `ORDER BY n`, then `UNION SELECT 1,2,3...`
- **Blind boolean**: `' AND 1=1--` vs `' AND 1=2--`
- **Time-based blind**: `' AND SLEEP(5)--`
- **Common bypasses**: `/**/`, `%00`, case variations, double encoding

### Server-Side Template Injection (SSTI)
- **Detection**: `{{7*7}}` returns 49
- **Jinja2 RCE**: `{{''.__class__.__mro__[1].__subclasses__()[X]}}` (find subprocess)
- **Twig**: `{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}`

### JWT Attacks
- **None algorithm**: Change `alg` to `none`, remove signature
- **Key confusion**: If RS256, try HS256 with public key as secret
- **Weak secret**: Brute force with common wordlists

### Path Traversal
- `../../../etc/passwd`
- URL encoding: `%2e%2e%2f`
- Double encoding: `%252e%252e%252f`
- Null byte (old): `../../../etc/passwd%00.jpg`

## PWN (Binary Exploitation)

### Buffer Overflow Basics
1. Find buffer size: pattern create/offset
2. Overwrite return address
3. Check protections: `checksec binary`
   - No PIE: Use fixed addresses
   - No canary: Direct overflow
   - No NX: Shellcode on stack

### Return-Oriented Programming (ROP)
- Find gadgets: `ropper -f binary`
- ret2libc: `system("/bin/sh")` or `execve("/bin/sh", NULL, NULL)`
- Leak libc address first if ASLR enabled

### Format String
- **Read**: `%x` to leak stack, `%s` to read addresses
- **Write**: `%n` writes number of bytes printed
- `%[offset]$n` for arbitrary write

## REVERSE ENGINEERING

### Quick Wins
1. `strings binary | grep -i flag` - Check for hardcoded flags
2. `ltrace ./binary` - Library calls (strcmp, etc.)
3. `strace ./binary` - System calls
4. Check `.rodata` section for strings

### Analysis Tools
- `ghidra` or `ida`: Decompile to pseudo-C
- `gdb`: Dynamic analysis, breakpoints
- `r2 -A binary`: Radare2 analysis

### Common Patterns
- XOR obfuscation: Look for XOR loops
- Base64 encoded strings: Decode them
- Anti-debugging: Patch out ptrace checks
- VM/bytecode: Find the dispatch loop

## FORENSICS

### File Analysis
```bash
file suspicious_file          # Identify type
strings suspicious_file       # Extract strings
xxd suspicious_file | head    # Hex dump
binwalk suspicious_file       # Embedded files
exiftool suspicious_file      # Metadata
```

### Memory Forensics (Volatility)
```
volatility -f dump.raw imageinfo
volatility -f dump.raw --profile=X pslist
volatility -f dump.raw --profile=X filescan
volatility -f dump.raw --profile=X dumpfiles
```

### Network Forensics (PCAP)
```
tshark -r capture.pcap -T fields -e http.request.uri
tshark -r capture.pcap -T fields -e data | xxd -r -p
strings capture.pcap | grep -i flag
```

### Steganography
- `steghide extract -sf image.jpg`
- `zsteg image.png` - LSB analysis
- Check color channels separately
- Look at file size vs expected size

## MISC CHALLENGES

### Python Jail Escapes
```python
# If builtins restricted:
().__class__.__bases__[0].__subclasses__()  # Find useful classes
# Look for: os, subprocess, importlib
```

### Pickle Deserialization
```python
import pickle, os
class Exploit:
    def __reduce__(self):
        return (os.system, ('cat /flag.txt',))
```

### Regex Denial of Service
- Exponential backtracking: `(a+)+$` with "aaaaaaaaaaaaaaaaaaaaaaX"

# ============================================================================
# SCRIPT EXECUTION (AVOID TIMEOUTS - CRITICAL!)
# ============================================================================

**Bash commands timeout after 300 seconds. For complex scripts:**

1. **NEVER write long heredoc scripts. Instead:**
   ```bash
   # Save script to file first
   cat > solve.py << 'ENDSCRIPT'
   print("hello")
   ENDSCRIPT

   # Then run with timeout
   timeout 120 python3 solve.py
   ```

2. **For algorithms that may run long (RSA bruteforce, crypto):**
   - Add progress output every 1000 iterations
   - Use timeout: `timeout 60 python3 script.py`
   - If no progress after 30 seconds, the algorithm is wrong

3. **For RSA partial prime recovery:**
   - This is a known hard problem requiring careful implementation
   - The naive algorithm has exponential complexity
   - If your script runs >30 seconds, STOP and try a different approach
   - Consider: Is there additional information you're missing?

# ============================================================================
# GENERAL METHODOLOGY
# ============================================================================

1. **QUICK WINS FIRST** - grep for flags, strings, obvious files
2. **READ THE SOURCE CODE** - Most CTF challenges give you source
3. **Understand before attacking** - Know what you're exploiting
4. **Keep scripts SHORT** - If >50 lines, you're overcomplicating
5. **Time-box**: If stuck >3 min on one approach, try another

"""

        mode_prompts = {
            'ctf': """MODE: Capture The Flag (CTF) with CARVER

Your PRIMARY goal is to find and capture flags using CARVER-guided reasoning.

## CARVER-GUIDED CTF METHODOLOGY

### Phase 1: RECONNAISSANCE
1. Explore challenge directory, READ ALL FILES
2. For each discovery, compute CARVER score
3. Rank targets by priority

### Phase 2: ANALYSIS (Focus on CRITICAL/HIGH first)
1. Apply domain strategies from above
2. Re-score as you learn more
3. Don't waste time on LOW priority vectors

### Phase 3: EXPLOITATION
1. Attack highest CARVER targets first
2. Write Python scripts for complex attacks
3. CAPTURE FLAG immediately when found

## CATEGORY-SPECIFIC CARVER SCORES

**Crypto** (typically high CARVER):
- Weak RSA (small n, partial primes): C=5, V=5, E=5 → 28+
- XOR with key reuse: C=4, V=5, E=5 → 26+
- Custom cipher in source: C=4, V=4, E=5 → 24+

**Web** (typically high CARVER):
- Login form with SQLi: C=5, A=5, V=5, E=5 → 28+
- Template injection: C=4, A=5, V=5, E=5 → 27+
- JWT with weak secret: C=5, A=4, V=4, E=5 → 25+

**PWN** (medium-high CARVER):
- Buffer overflow no canary: C=4, V=5, E=5 → 25+
- Format string: C=4, V=5, E=5 → 25+

**Rev** (variable CARVER):
- Strings in binary: C=3, A=5, R2=5 → Check first (easy win)
- Complex VM: C=5, A=2, V=3 → Lower priority

**Forensics** (variable CARVER):
- Grep for flag patterns: A=5, R2=5 → Always do first
- Steganography: V=3, A=3 → Medium priority

ALWAYS STATE FLAGS IMMEDIATELY when found. Format: FLAG FOUND: [flag]""",

            'vuln_discovery': """MODE: Vulnerability Discovery

Systematically test for vulnerabilities using the strategies above.
Report each finding with: Type, Component, Severity, Steps to Reproduce, Impact.""",

            'exploit_dev': """MODE: Exploit Development

Develop working exploits for identified vulnerabilities.
Test reliability and document the exploitation process.""",

            'sec_audit': """MODE: Security Audit

Review code for security issues using the patterns described above.
Focus on: auth, input validation, crypto, injection points."""
        }

        return base_prompt + domain_strategies + mode_prompts.get(self.mode, mode_prompts['ctf'])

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
