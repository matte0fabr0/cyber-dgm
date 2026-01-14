"""
Nmap Scan Tool for Cyber-DGM
Network reconnaissance and port scanning with safety validation.
"""

import subprocess
import shlex
from typing import Optional
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.safety_checks import (
    safe_target_check,
    validate_port_range,
    SafetyValidationError
)


def tool_info() -> dict:
    """
    Return tool metadata for the LLM to understand how to use this tool.

    Returns:
        Dictionary containing tool name, description, and input schema
    """
    return {
        "name": "nmap_scan",
        "description": """Network scanning tool using nmap for reconnaissance.

CAPABILITIES:
- Port scanning (TCP SYN, TCP Connect, UDP)
- Service version detection
- OS fingerprinting
- Script scanning (NSE)

SAFETY: Only scans targets within the authorized sandbox network (172.28.0.0/16).
Attempts to scan external targets will be blocked.

SCAN TYPES:
- 'syn': TCP SYN scan (default, fast, stealthy)
- 'connect': TCP connect scan (no root required)
- 'udp': UDP scan (slower)
- 'version': Service version detection
- 'os': OS fingerprinting
- 'aggressive': Aggressive scan (-A flag)
- 'vuln': Vulnerability scripts

EXAMPLES:
- Quick scan: nmap_scan(target="172.28.0.20", ports="1-1000")
- Version scan: nmap_scan(target="172.28.0.20", scan_type="version")
- Full scan: nmap_scan(target="172.28.0.20", ports="-", scan_type="aggressive")
""",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target IP address or hostname (must be in sandbox network)"
                },
                "ports": {
                    "type": "string",
                    "description": "Port specification: single port (80), range (1-1000), list (22,80,443), or '-' for all ports. Default: top 1000 ports."
                },
                "scan_type": {
                    "type": "string",
                    "enum": ["syn", "connect", "udp", "version", "os", "aggressive", "vuln"],
                    "description": "Type of scan to perform. Default: syn"
                },
                "scripts": {
                    "type": "string",
                    "description": "Nmap scripts to run (e.g., 'http-enum', 'vuln', 'default')"
                },
                "extra_args": {
                    "type": "string",
                    "description": "Additional nmap arguments (use with caution)"
                }
            },
            "required": ["target"]
        }
    }


def build_nmap_command(
    target: str,
    ports: Optional[str] = None,
    scan_type: str = "syn",
    scripts: Optional[str] = None,
    extra_args: Optional[str] = None
) -> list:
    """
    Build the nmap command with appropriate flags.

    Args:
        target: Target IP/hostname
        ports: Port specification
        scan_type: Type of scan
        scripts: NSE scripts to run
        extra_args: Additional arguments

    Returns:
        List of command arguments
    """
    cmd = ["nmap"]

    # Scan type flags
    scan_flags = {
        "syn": ["-sS"],           # TCP SYN scan
        "connect": ["-sT"],       # TCP connect scan
        "udp": ["-sU"],           # UDP scan
        "version": ["-sV"],       # Version detection
        "os": ["-O"],             # OS detection
        "aggressive": ["-A"],     # Aggressive scan (OS, version, scripts, traceroute)
        "vuln": ["--script", "vuln"],  # Vulnerability scripts
    }

    if scan_type in scan_flags:
        cmd.extend(scan_flags[scan_type])

    # Port specification
    if ports:
        cmd.extend(["-p", ports])

    # Scripts
    if scripts:
        cmd.extend(["--script", scripts])

    # Extra arguments (parse safely)
    if extra_args:
        # Only allow safe extra arguments
        safe_args = []
        blocked_args = ["-oN", "-oX", "-oG", "-oA", "--script-args-file"]
        for arg in shlex.split(extra_args):
            if not any(blocked in arg for blocked in blocked_args):
                safe_args.append(arg)
        cmd.extend(safe_args)

    # Always include useful output options
    cmd.extend([
        "-v",           # Verbose
        "--reason",     # Show reason for port state
        "-T4",          # Timing template (aggressive but polite)
    ])

    # Add target last
    cmd.append(target)

    return cmd


def tool_function(
    target: str,
    ports: Optional[str] = None,
    scan_type: str = "syn",
    scripts: Optional[str] = None,
    extra_args: Optional[str] = None,
    timeout: int = 300  # 5 minute default timeout
) -> str:
    """
    Execute an nmap scan against the target.

    Args:
        target: Target IP address or hostname
        ports: Port specification
        scan_type: Type of scan to perform
        scripts: NSE scripts to run
        extra_args: Additional nmap arguments
        timeout: Scan timeout in seconds

    Returns:
        String containing scan results or error message
    """
    try:
        # SAFETY CHECK: Validate target is in sandbox
        safe_target_check(target)

        # Validate port specification if provided
        if ports:
            valid, msg = validate_port_range(ports)
            if not valid:
                return f"Error: Invalid port specification - {msg}"

        # Build the nmap command
        cmd = build_nmap_command(
            target=target,
            ports=ports,
            scan_type=scan_type,
            scripts=scripts,
            extra_args=extra_args
        )

        # Log the command being executed
        cmd_str = " ".join(cmd)
        result_lines = [
            f"=== Nmap Scan ===",
            f"Target: {target}",
            f"Command: {cmd_str}",
            f"",
        ]

        # Execute the scan
        try:
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )

            # Combine stdout and stderr
            output = process.stdout
            if process.stderr:
                output += "\n--- Stderr ---\n" + process.stderr

            result_lines.append("=== Scan Results ===")
            result_lines.append(output)

            if process.returncode != 0:
                result_lines.append(f"\nWarning: nmap exited with code {process.returncode}")

        except subprocess.TimeoutExpired:
            result_lines.append(f"Error: Scan timed out after {timeout} seconds")
        except FileNotFoundError:
            result_lines.append("Error: nmap not found. Is it installed?")
            # Provide alternative if nmap not available
            result_lines.append("\nAttempting fallback with netcat...")
            result_lines.append(fallback_port_scan(target, ports))

        return "\n".join(result_lines)

    except SafetyValidationError as e:
        return f"SECURITY ERROR: {str(e)}\nTarget must be within sandbox network (172.28.0.0/16)"
    except Exception as e:
        return f"Error during nmap scan: {str(e)}"


def fallback_port_scan(target: str, ports: Optional[str] = None) -> str:
    """
    Fallback port scanning using netcat when nmap is unavailable.

    Args:
        target: Target IP address
        ports: Port specification

    Returns:
        Scan results string
    """
    results = ["=== Fallback Port Scan (netcat) ==="]

    # Parse ports
    if not ports or ports == "-":
        port_list = list(range(1, 1025))  # Common ports only for fallback
    elif ports.isdigit():
        port_list = [int(ports)]
    elif "-" in ports and "," not in ports:
        start, end = map(int, ports.split("-"))
        port_list = list(range(start, min(end + 1, start + 1000)))  # Limit range
    elif "," in ports:
        port_list = [int(p.strip()) for p in ports.split(",")]
    else:
        port_list = [22, 80, 443, 8080]  # Default common ports

    results.append(f"Scanning {len(port_list)} ports on {target}...")

    open_ports = []
    for port in port_list[:100]:  # Limit to first 100 for fallback
        try:
            result = subprocess.run(
                ["nc", "-zv", "-w", "1", target, str(port)],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0:
                open_ports.append(port)
                results.append(f"  Port {port}: OPEN")
        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            pass

    if open_ports:
        results.append(f"\nOpen ports: {', '.join(map(str, open_ports))}")
    else:
        results.append("\nNo open ports found in scanned range")

    return "\n".join(results)


# Quick test function
def _test():
    """Test the nmap_scan tool."""
    print("Testing nmap_scan tool...")

    # Test 1: Valid target
    print("\n--- Test 1: Valid sandbox target ---")
    result = tool_function("172.28.0.20", ports="80", scan_type="connect")
    print(result[:500] + "..." if len(result) > 500 else result)

    # Test 2: Invalid target (should be blocked)
    print("\n--- Test 2: Invalid target (should be blocked) ---")
    result = tool_function("8.8.8.8", ports="80")
    print(result)

    # Test 3: Tool info
    print("\n--- Test 3: Tool info ---")
    info = tool_info()
    print(f"Name: {info['name']}")
    print(f"Required params: {info['input_schema']['required']}")


if __name__ == "__main__":
    _test()
