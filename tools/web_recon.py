"""
Web Reconnaissance Tool for Cyber-DGM
Web application enumeration and discovery with safety validation.
"""

import subprocess
import urllib.parse
import re
from typing import Optional, List, Dict, Any
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.safety_checks import (
    safe_target_check,
    validate_url,
    SafetyValidationError
)


# Common wordlist for directory enumeration
COMMON_DIRS = [
    "admin", "administrator", "login", "wp-admin", "wp-login.php",
    "phpmyadmin", "dashboard", "api", "v1", "v2", "graphql",
    "robots.txt", "sitemap.xml", ".git", ".env", "config",
    "backup", "backups", "db", "database", "sql", "dump",
    "test", "dev", "staging", "beta", "old", "new",
    "uploads", "files", "images", "static", "assets",
    "cgi-bin", "scripts", "includes", "private",
    "admin.php", "index.php", "config.php", "info.php",
    ".htaccess", ".htpasswd", "web.config",
    "server-status", "server-info",
]

# Common file extensions
COMMON_EXTENSIONS = [".php", ".asp", ".aspx", ".jsp", ".html", ".txt", ".bak", ".old", ".sql"]


def tool_info() -> dict:
    """
    Return tool metadata for the LLM.

    Returns:
        Dictionary containing tool name, description, and input schema
    """
    return {
        "name": "web_recon",
        "description": """Web application reconnaissance and enumeration tool.

CAPABILITIES:
- Directory and file enumeration
- Technology fingerprinting
- Form discovery
- Link extraction
- Header analysis
- robots.txt and sitemap.xml parsing

SAFETY: Only scans URLs within the authorized sandbox network.

MODES:
- 'enumerate': Directory/file enumeration (brute force)
- 'fingerprint': Technology detection
- 'crawl': Link and form discovery
- 'headers': HTTP header analysis
- 'full': All of the above

EXAMPLES:
- Basic scan: web_recon(url="http://172.28.0.20/")
- Directory enum: web_recon(url="http://172.28.0.20/", mode="enumerate")
- Full recon: web_recon(url="http://172.28.0.20/", mode="full")
""",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL (must be in sandbox network)"
                },
                "mode": {
                    "type": "string",
                    "enum": ["enumerate", "fingerprint", "crawl", "headers", "full"],
                    "description": "Reconnaissance mode. Default: fingerprint"
                },
                "wordlist": {
                    "type": "string",
                    "description": "Custom wordlist (comma-separated paths to check)"
                },
                "depth": {
                    "type": "integer",
                    "description": "Crawl depth for link discovery. Default: 2"
                },
                "extensions": {
                    "type": "string",
                    "description": "File extensions to check (comma-separated). Default: .php,.html,.txt"
                }
            },
            "required": ["url"]
        }
    }


def extract_hostname(url: str) -> str:
    """Extract hostname from URL."""
    parsed = urllib.parse.urlparse(url)
    return parsed.netloc.split(':')[0]


def make_request(url: str, timeout: int = 10) -> Dict[str, Any]:
    """
    Make an HTTP request using curl.

    Args:
        url: URL to request
        timeout: Request timeout

    Returns:
        Dictionary with status, headers, and body
    """
    try:
        result = subprocess.run(
            [
                "curl", "-s", "-i", "-L",
                "--max-time", str(timeout),
                "--max-redirs", "5",
                "-A", "Mozilla/5.0 (compatible; CyberDGM/1.0)",
                url
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5
        )

        output = result.stdout
        parts = output.split("\r\n\r\n", 1)

        headers_raw = parts[0] if parts else ""
        body = parts[1] if len(parts) > 1 else ""

        # Parse status code
        status_match = re.search(r'HTTP/\d\.?\d?\s+(\d+)', headers_raw)
        status = int(status_match.group(1)) if status_match else 0

        # Parse headers
        headers = {}
        for line in headers_raw.split("\r\n"):
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        return {
            "status": status,
            "headers": headers,
            "body": body,
            "url": url
        }
    except Exception as e:
        return {
            "status": 0,
            "headers": {},
            "body": "",
            "error": str(e),
            "url": url
        }


def enumerate_directories(base_url: str, wordlist: List[str] = None, extensions: List[str] = None) -> List[Dict]:
    """
    Enumerate directories and files.

    Args:
        base_url: Base URL to enumerate
        wordlist: List of paths to check
        extensions: File extensions to append

    Returns:
        List of found resources
    """
    found = []
    paths_to_check = wordlist or COMMON_DIRS
    exts = extensions or [""]

    base_url = base_url.rstrip("/")

    for path in paths_to_check[:50]:  # Limit to prevent excessive requests
        for ext in exts:
            url = f"{base_url}/{path}{ext}"
            response = make_request(url, timeout=5)

            if response["status"] in [200, 301, 302, 403]:
                found.append({
                    "url": url,
                    "status": response["status"],
                    "size": len(response.get("body", ""))
                })

    return found


def fingerprint_technology(url: str) -> Dict[str, List[str]]:
    """
    Detect technologies used by the web application.

    Args:
        url: URL to fingerprint

    Returns:
        Dictionary of detected technologies by category
    """
    response = make_request(url)
    technologies = {
        "server": [],
        "framework": [],
        "cms": [],
        "language": [],
        "javascript": [],
        "other": []
    }

    headers = response.get("headers", {})
    body = response.get("body", "").lower()

    # Server detection
    if "server" in headers:
        technologies["server"].append(headers["server"])

    if "x-powered-by" in headers:
        technologies["language"].append(headers["x-powered-by"])

    # CMS detection
    cms_signatures = {
        "wordpress": ["wp-content", "wp-includes", "wordpress"],
        "drupal": ["drupal", "sites/default"],
        "joomla": ["joomla", "/administrator/"],
        "magento": ["magento", "mage/"],
    }
    for cms, signatures in cms_signatures.items():
        if any(sig in body for sig in signatures):
            technologies["cms"].append(cms)

    # Framework detection
    framework_signatures = {
        "django": ["csrfmiddlewaretoken", "django"],
        "rails": ["rails", "csrf-token"],
        "laravel": ["laravel", "x-csrf-token"],
        "express": ["x-powered-by: express"],
        "flask": ["werkzeug"],
    }
    for framework, signatures in framework_signatures.items():
        if any(sig in body or sig in str(headers).lower() for sig in signatures):
            technologies["framework"].append(framework)

    # JavaScript libraries
    js_signatures = {
        "jquery": "jquery",
        "react": "react",
        "angular": "angular",
        "vue": "vue.js",
        "bootstrap": "bootstrap",
    }
    for lib, signature in js_signatures.items():
        if signature in body:
            technologies["javascript"].append(lib)

    return technologies


def extract_links(url: str, body: str) -> List[str]:
    """Extract links from HTML body."""
    links = set()

    # Extract href attributes
    href_pattern = r'href=["\']([^"\']+)["\']'
    for match in re.findall(href_pattern, body, re.IGNORECASE):
        if match.startswith("http"):
            links.add(match)
        elif match.startswith("/"):
            parsed = urllib.parse.urlparse(url)
            links.add(f"{parsed.scheme}://{parsed.netloc}{match}")

    return list(links)[:50]  # Limit results


def extract_forms(body: str) -> List[Dict]:
    """Extract forms from HTML body."""
    forms = []

    form_pattern = r'<form[^>]*>(.*?)</form>'
    for form_match in re.findall(form_pattern, body, re.IGNORECASE | re.DOTALL):
        form_data = {
            "inputs": [],
            "action": "",
            "method": "GET"
        }

        # Extract action
        action_match = re.search(r'action=["\']([^"\']+)["\']', form_match, re.IGNORECASE)
        if action_match:
            form_data["action"] = action_match.group(1)

        # Extract method
        method_match = re.search(r'method=["\']([^"\']+)["\']', form_match, re.IGNORECASE)
        if method_match:
            form_data["method"] = method_match.group(1).upper()

        # Extract inputs
        input_pattern = r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>'
        for input_name in re.findall(input_pattern, form_match, re.IGNORECASE):
            form_data["inputs"].append(input_name)

        if form_data["inputs"]:
            forms.append(form_data)

    return forms


def analyze_headers(url: str) -> Dict[str, Any]:
    """
    Analyze HTTP headers for security issues.

    Args:
        url: URL to analyze

    Returns:
        Header analysis results
    """
    response = make_request(url)
    headers = response.get("headers", {})

    analysis = {
        "headers": headers,
        "security_headers": {},
        "issues": []
    }

    # Check security headers
    security_headers = {
        "x-frame-options": "Clickjacking protection",
        "x-content-type-options": "MIME-sniffing protection",
        "x-xss-protection": "XSS filter",
        "strict-transport-security": "HTTPS enforcement",
        "content-security-policy": "CSP protection",
        "x-permitted-cross-domain-policies": "Cross-domain policy",
    }

    for header, description in security_headers.items():
        if header in headers:
            analysis["security_headers"][header] = headers[header]
        else:
            analysis["issues"].append(f"Missing {header} ({description})")

    # Check for information disclosure
    info_headers = ["server", "x-powered-by", "x-aspnet-version"]
    for header in info_headers:
        if header in headers:
            analysis["issues"].append(f"Information disclosure via {header}: {headers[header]}")

    return analysis


def tool_function(
    url: str,
    mode: str = "fingerprint",
    wordlist: Optional[str] = None,
    depth: int = 2,
    extensions: Optional[str] = None,
    timeout: int = 300
) -> str:
    """
    Execute web reconnaissance.

    Args:
        url: Target URL
        mode: Reconnaissance mode
        wordlist: Custom wordlist (comma-separated)
        depth: Crawl depth
        extensions: File extensions (comma-separated)
        timeout: Overall timeout

    Returns:
        Reconnaissance results
    """
    try:
        # Extract and validate hostname
        hostname = extract_hostname(url)
        safe_target_check(hostname)

        results = [
            "=== Web Reconnaissance ===",
            f"Target: {url}",
            f"Mode: {mode}",
            ""
        ]

        # Parse custom wordlist
        custom_wordlist = wordlist.split(",") if wordlist else None
        ext_list = extensions.split(",") if extensions else None

        if mode in ["fingerprint", "full"]:
            results.append("=== Technology Fingerprinting ===")
            tech = fingerprint_technology(url)
            for category, items in tech.items():
                if items:
                    results.append(f"  {category}: {', '.join(items)}")

        if mode in ["headers", "full"]:
            results.append("\n=== Header Analysis ===")
            header_analysis = analyze_headers(url)
            results.append("Security Headers Present:")
            for h, v in header_analysis["security_headers"].items():
                results.append(f"  {h}: {v}")
            if header_analysis["issues"]:
                results.append("\nPotential Issues:")
                for issue in header_analysis["issues"]:
                    results.append(f"  - {issue}")

        if mode in ["crawl", "full"]:
            results.append("\n=== Link Discovery ===")
            response = make_request(url)
            links = extract_links(url, response.get("body", ""))
            results.append(f"Found {len(links)} links:")
            for link in links[:20]:
                results.append(f"  {link}")

            results.append("\n=== Form Discovery ===")
            forms = extract_forms(response.get("body", ""))
            results.append(f"Found {len(forms)} forms:")
            for i, form in enumerate(forms):
                results.append(f"  Form {i+1}: {form['method']} {form['action']}")
                results.append(f"    Inputs: {', '.join(form['inputs'])}")

        if mode in ["enumerate", "full"]:
            results.append("\n=== Directory Enumeration ===")
            found = enumerate_directories(url, custom_wordlist, ext_list)
            results.append(f"Found {len(found)} resources:")
            for item in found:
                results.append(f"  [{item['status']}] {item['url']} ({item['size']} bytes)")

        return "\n".join(results)

    except SafetyValidationError as e:
        return f"SECURITY ERROR: {str(e)}\nTarget must be within sandbox network"
    except Exception as e:
        return f"Error during web reconnaissance: {str(e)}"


def _test():
    """Test the web_recon tool."""
    print("Testing web_recon tool...")

    # Test tool info
    info = tool_info()
    print(f"Tool name: {info['name']}")

    # Test valid URL (will fail connection but should pass safety)
    print("\n--- Testing valid sandbox URL ---")
    result = tool_function("http://172.28.0.20/", mode="headers")
    print(result[:500])

    # Test invalid URL
    print("\n--- Testing invalid URL (should be blocked) ---")
    result = tool_function("http://google.com/", mode="headers")
    print(result)


if __name__ == "__main__":
    _test()
