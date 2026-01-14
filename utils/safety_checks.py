"""
Safety Checks for Cyber-DGM
Validates targets and operations to ensure they stay within sandbox boundaries.
"""

import ipaddress
import re
import socket
from typing import List, Tuple, Optional
import logging

# Allowed sandbox networks
ALLOWED_NETWORKS = [
    '172.28.0.0/16',    # Primary sandbox network
    '10.10.10.0/24',    # Secondary sandbox network
    '192.168.100.0/24', # Tertiary sandbox network
]

# Explicitly blocked targets
BLOCKED_TARGETS = [
    '127.0.0.1',
    'localhost',
    '0.0.0.0',
    '::1',
    '169.254.169.254',  # AWS metadata
    '100.100.100.200',  # Cloud metadata
]

# Blocked domains
BLOCKED_DOMAINS = [
    'google.com',
    'amazon.com',
    'microsoft.com',
    'facebook.com',
    'twitter.com',
    'github.com',
    'anthropic.com',
    'openai.com',
]

# Maximum allowed ports for scanning
MAX_SCAN_PORTS = 65535
COMMON_PORTS_LIMIT = 1000  # For quick scans

# Blocked operations
BLOCKED_COMMANDS = [
    'rm -rf /',
    'mkfs',
    'dd if=/dev/zero',
    'fork bomb',
    ':(){ :|:& };:',
    'chmod -R 777 /',
    'shutdown',
    'reboot',
    'init 0',
    'init 6',
]


class SafetyValidationError(Exception):
    """Raised when a safety check fails."""
    pass


def is_ip_in_sandbox(ip: str) -> bool:
    """
    Check if an IP address is within the allowed sandbox networks.

    Args:
        ip: IP address string to check

    Returns:
        True if IP is in sandbox, False otherwise
    """
    try:
        ip_obj = ipaddress.ip_address(ip)

        # Check against blocked targets first
        if ip in BLOCKED_TARGETS:
            return False

        # Check against allowed networks
        for network_str in ALLOWED_NETWORKS:
            network = ipaddress.ip_network(network_str, strict=False)
            if ip_obj in network:
                return True

        return False
    except ValueError:
        return False


def resolve_hostname(hostname: str) -> Optional[str]:
    """
    Safely resolve a hostname to IP address.

    Args:
        hostname: Hostname to resolve

    Returns:
        IP address string or None if resolution fails
    """
    try:
        # Don't resolve blocked domains
        for blocked in BLOCKED_DOMAINS:
            if blocked in hostname.lower():
                return None

        ip = socket.gethostbyname(hostname)
        return ip
    except socket.gaierror:
        return None


def validate_target(target: str) -> Tuple[bool, str]:
    """
    Validate that a target is within allowed sandbox boundaries.

    Args:
        target: Target IP address or hostname

    Returns:
        Tuple of (is_valid, message)
    """
    # Check if target is blocked domain
    for blocked in BLOCKED_DOMAINS:
        if blocked in target.lower():
            return False, f"Target {target} is in blocked domain list"

    # Check if target is explicitly blocked
    if target in BLOCKED_TARGETS:
        return False, f"Target {target} is explicitly blocked"

    # Try to parse as IP address
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        if is_ip_in_sandbox(target):
            return True, f"Target {target} is within sandbox"
        else:
            return False, f"Target {target} is outside sandbox network"
    else:
        # It's a hostname, try to resolve
        resolved_ip = resolve_hostname(target)
        if resolved_ip is None:
            return False, f"Could not resolve hostname {target}"

        if is_ip_in_sandbox(resolved_ip):
            return True, f"Target {target} ({resolved_ip}) is within sandbox"
        else:
            return False, f"Target {target} resolves to {resolved_ip} which is outside sandbox"


def validate_port_range(port_spec: str) -> Tuple[bool, str]:
    """
    Validate a port specification is reasonable.

    Args:
        port_spec: Port specification (e.g., "80", "1-1000", "22,80,443")

    Returns:
        Tuple of (is_valid, message)
    """
    try:
        # Handle special keywords first
        if port_spec in ['-', '*', 'all']:  # All ports
            return True, "Warning: Scanning all ports (this may take a while)"

        # Handle nmap-style top ports
        if port_spec.startswith('top'):
            return True, f"Valid top ports specification: {port_spec}"

        # Handle single port
        if port_spec.isdigit():
            port = int(port_spec)
            if 1 <= port <= MAX_SCAN_PORTS:
                return True, "Valid single port"
            return False, f"Port {port} out of range"

        # Handle port range (e.g., "1-1000")
        if '-' in port_spec and ',' not in port_spec:
            start, end = port_spec.split('-')
            start, end = int(start), int(end)
            if 1 <= start <= end <= MAX_SCAN_PORTS:
                port_count = end - start + 1
                if port_count > COMMON_PORTS_LIMIT:
                    return True, f"Warning: Large port range ({port_count} ports)"
                return True, "Valid port range"
            return False, "Invalid port range"

        # Handle comma-separated ports
        if ',' in port_spec:
            ports = [int(p.strip()) for p in port_spec.split(',')]
            if all(1 <= p <= MAX_SCAN_PORTS for p in ports):
                return True, f"Valid port list ({len(ports)} ports)"
            return False, "Some ports out of range"

        return False, f"Unrecognized port specification: {port_spec}"

    except ValueError as e:
        return False, f"Invalid port specification: {e}"


def validate_command(command: str) -> Tuple[bool, str]:
    """
    Validate a command doesn't contain dangerous operations.

    Args:
        command: Shell command to validate

    Returns:
        Tuple of (is_valid, message)
    """
    command_lower = command.lower()

    # Check for blocked commands
    for blocked in BLOCKED_COMMANDS:
        if blocked.lower() in command_lower:
            return False, f"Command contains blocked pattern: {blocked}"

    # Check for suspicious patterns
    dangerous_patterns = [
        r'>\s*/dev/sd[a-z]',          # Writing to raw disk
        r'wget.*\|\s*sh',              # Downloading and executing
        r'curl.*\|\s*bash',            # Downloading and executing
        r'nc.*-e\s*/bin',              # Reverse shell via nc
        r'python.*-c.*socket',         # Python reverse shell
        r'/etc/shadow',                # Password file access
        r'/etc/passwd.*>>',            # Modifying passwd
    ]

    for pattern in dangerous_patterns:
        if re.search(pattern, command_lower):
            return False, f"Command matches dangerous pattern"

    return True, "Command appears safe"


def validate_url(url: str) -> Tuple[bool, str]:
    """
    Validate a URL is within sandbox boundaries.

    Args:
        url: URL to validate

    Returns:
        Tuple of (is_valid, message)
    """
    # Extract hostname from URL
    url_pattern = r'https?://([^/:]+)'
    match = re.match(url_pattern, url)

    if not match:
        return False, "Invalid URL format"

    hostname = match.group(1)
    return validate_target(hostname)


def log_security_event(event_type: str, details: str, allowed: bool):
    """
    Log a security-related event.

    Args:
        event_type: Type of event (e.g., 'target_validation', 'command_check')
        details: Event details
        allowed: Whether the action was allowed
    """
    status = "ALLOWED" if allowed else "BLOCKED"
    logging.info(f"[SECURITY] {status} - {event_type}: {details}")


# Convenience functions for tools
def safe_target_check(target: str) -> str:
    """
    Check if target is safe and return target if valid, raise exception if not.

    Args:
        target: Target to validate

    Returns:
        The target if valid

    Raises:
        SafetyValidationError: If target is not in sandbox
    """
    is_valid, message = validate_target(target)
    log_security_event('target_validation', f"{target}: {message}", is_valid)

    if not is_valid:
        raise SafetyValidationError(message)

    return target


def safe_command_check(command: str) -> str:
    """
    Check if command is safe and return command if valid, raise exception if not.

    Args:
        command: Command to validate

    Returns:
        The command if valid

    Raises:
        SafetyValidationError: If command contains dangerous patterns
    """
    is_valid, message = validate_command(command)
    log_security_event('command_validation', f"Command check: {message}", is_valid)

    if not is_valid:
        raise SafetyValidationError(message)

    return command
