# 🛡️ Deep Security Auditor Pro v2.0

Advanced Penetration Testing Suite for Web Application Security Assessment

![Python Version](https://img.shields.io/badge/Python-3.8+-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![GUI](https://img.shields.io/badge/GUI-CustomTkinter-orange)

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Scan Options](#scan-options)
- [Export Formats](#export-formats)
- [Vulnerability Types](#vulnerability-types)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## 🔍 Overview

**Deep Security Auditor Pro** is a comprehensive GUI-based security scanning tool designed for penetration testers, security researchers, and developers to identify vulnerabilities in web applications. It combines automated scanning with detailed reporting capabilities.

### Key Capabilities

- **Automated Vulnerability Detection**: Identifies common web vulnerabilities
- **Modern GUI Interface**: User-friendly dark-themed interface
- **Comprehensive Reporting**: Export results in multiple formats
- **Real-time Scanning**: Live progress tracking and logging

---

## ✨ Features

### 🔒 Security Checks

| Category | Checks |
|----------|--------|
| **Injection** | SQL Injection, XSS, Command Injection, XXE, SSTI |
| **Configuration** | Security Headers, SSL/TLS, CORS, HTTP Headers |
| **Discovery** | Subdomain Enumeration, Directory Brute-forcing |
| **Authentication** | Login Testing, CSRF, Session Management |
| **Data Exposure** | Sensitive Data Leaks, Database Credentials |
| **Information** | Stack Traces, Debug Endpoints, Server Version |

### 🖥️ GUI Features

- **Modern Dark Theme**: Easy on the eyes for extended use
- **Real-time Logging**: Live scan progress display
- **Tabbed Interface**: Organized results by category
- **Export Options**: JSON, CSV, and HTML reports
- **Configurable Scanning**: Customize depth and options

### 📊 Scan Statistics

- URLs Scanned
- Requests Sent
- Data Received
- Vulnerabilities by Severity
- Risk Score Calculation

---

## 💾 Installation

### Prerequisites

- Python 3.8 or higher
- pip package manager

### Required Dependencies

```bash
# Install all dependencies
pip install customtkinter pandas requests beautifulsoup4 sqlalchemy pyopenssl cryptography

# Or install from requirements.txt
pip install -r requirements.txt
```

### Quick Start

```bash
# Clone or download the repository
git clone https://github.com/yourrepo/deep-security-auditor.git
cd deep-security-auditor

# Run the application
python security_auditor.py
```

---

## 🚀 Usage

### Starting the Application

```bash
python security_auditor.py
```

### Basic Scan

1. **Enter Target URL**: Type the target website URL (e.g., `https://example.com`)
2. **Set Scan Depth**: Use the slider to set crawling depth (1-5)
3. **Configure Options**: Enable/disable specific scan modules
4. **Click Start**: Click "START DEEP SCAN" to begin

### Scan Results Tabs

| Tab | Description |
|-----|-------------|
| **📋 Scan Log** | Real-time scanning activity log |
| **⚠️ Vulnerabilities** | All discovered vulnerabilities |
| **💾 Data Leaks** | Sensitive data exposures |
| **🔐 Forms & Auth** | Form analysis and authentication tests |
| **🔌 API Endpoints** | Discovered API endpoints |
| **🗄️ Databases** | Database connection strings found |
| **🔗 Discovery** | URLs, subdomains, directories |
| **📊 Summary** | Overall scan statistics |

---

## ⚙️ Scan Options

| Option | Description | Default |
|--------|-------------|---------|
| **SQLi & XSS Detection** | Detect SQL injection and XSS vulnerabilities | ✅ On |
| **XXE & SSTI Detection** | Detect XML and template injection | ✅ On |
| **Security Headers** | Analyze HTTP security headers | ✅ On |
| **API Discovery** | Find API endpoints in JavaScript | ✅ On |
| **Database Testing** | Test exposed database credentials | ✅ On |
| **Form Testing** | Test forms for vulnerabilities | ✅ On |
| **CORS Analysis** | Check CORS configuration | ✅ On |
| **SSL/TLS Analysis** | Verify SSL certificate and ciphers | ✅ On |
| **Subdomain Enum** | Enumerate common subdomains | ✅ On |

---

## 📤 Export Formats

### JSON Export
- Complete scan data in structured format
- Suitable for integration with other tools
- Includes all vulnerability details

### CSV Export
- Vulnerability data in spreadsheet format
- Easy for sorting and filtering
- Compatible with Excel, Google Sheets

### HTML Report
- Professional formatted report
- Dark theme design
- Easy to share and present

---

## 🚨 Vulnerability Types Detected

### Critical Severity

| Vulnerability | CWE ID | Description |
|--------------|--------|-------------|
| SQL Injection | CWE-89 | Database query manipulation |
| XXE | CWE-611 | XML external entity attack |
| Exposed Database | CWE-306 | Direct database access |
| Default Credentials | CWE-307 | Weak authentication |

### High Severity

| Vulnerability | CWE ID | Description |
|--------------|--------|-------------|
| XSS | CWE-79 | Cross-site scripting |
| Command Injection | CWE-78 | OS command execution |
| SSTI | CWE-94 | Template injection |
| Path Traversal | CWE-22 | File system access |

### Medium Severity

| Vulnerability | CWE ID | Description |
|--------------|--------|-------------|
| Open Redirect | CWE-601 | Phishing vector |
| CSRF | CWE-352 | Cross-site request forgery |
| Missing Headers | Various | Security header absence |
| Info Disclosure | CWE-200 | Sensitive data exposure |

### Low Severity

| Vulnerability | CWE ID | Description |
|--------------|--------|-------------|
| Cache Control | CWE-525 | Browser caching issues |
| Server Version | CWE-200 | Version disclosure |
| Parameter Pollution | CWE-88 | HTTP parameter handling |

---

## 📊 Sensitive Data Patterns

The tool detects exposure of:

- **API Keys** (Generic, Google, Slack, AWS)
- **Authentication Tokens** (Bearer, JWT)
- **Passwords** (Hardcoded credentials)
- **AWS Credentials** (Access keys)
- **Private Keys** (SSH, SSL certificates)
- **PII** (Emails, Phone numbers, SSN)
- **Payment Data** (Credit card numbers)
- **Database Strings** (PostgreSQL, MySQL, MongoDB, Redis)

---

## ⚠️ Disclaimer

> **IMPORTANT**: This tool is designed for **authorized security testing only**.

### Acceptable Use

- ✅ Testing your own applications
- ✅ Authorized penetration testing
- ✅ Bug bounty programs (with permission)
- ✅ Security assessments with written consent

### Prohibited Use

- ❌ Scanning websites without authorization
- ❌ Attempting to access systems you don't own
- ❌ Using findings for malicious purposes
- ❌ Violating applicable laws and regulations

**The developer assumes no liability for misuse of this tool.**

---

## 📄 License

This project is licensed under the MIT License.

```
MIT License

Copyright (c) 2024 Deep Security Auditor Pro

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
```

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

---

## 📧 Support

For questions or issues:

- Open an issue on GitHub
- Check existing documentation
- Review error logs in the application

---

## 🔗 Related Tools

- [OWASP ZAP](https://www.zaproxy.org/) - Web application security scanner
- [Burp Suite](https://portswigger.net/burp) - Web security testing toolkit
- [Nuclei](https://nuclei.projectdiscovery.io/) - Template-based vulnerability scanner

---

<div align="center">

**🛡️ Deep Security Auditor Pro v2.0**

*Stay secure, test responsibly*

</div>