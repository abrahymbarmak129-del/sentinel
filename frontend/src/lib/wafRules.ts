// GENERATED FILE. Do not edit by hand.
// Source of truth: gateway/defense/waf.js — regenerate with `node frontend/scripts/export-rules.mjs`.

export interface WafRuleSpec {
  id: string;
  name: string;
  owasp: string;
  category: string;
  tag: string;
  score: number;
  mode: 'enforcing' | 'maximum';
  action: string;
  priority: number;
  pattern: string | null;
}

export interface WafCoverage {
  generated_at: string;
  rules_total: number;
  rules_enforcing: number;
  rules_max_mode: number;
  blocked: number;
  false_positives: number;
  benign_requests: number;
  live_blocked: number | null;
  live_total: number | null;
  owasp_categories: string[];
}

export const WAF_RULE_SET = {
  "generated_from": "gateway/defense/waf.js",
  "generated_at": "2026-12-18T20:10:05.723Z",
  "rules": [
    {
      "id": "SQLI-001",
      "name": "SQL tautology",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 1,
      "pattern": "(\\bor\\b|\\band\\b|\\|\\||&&)\\s*['\"]?\\s*\\w*\\s*['\"]?\\s*(=|like)\\s*['\"]?\\s*\\w*['\"]?\\s*(--|#|\\/\\*|$|\\b)"
    },
    {
      "id": "SQLI-002",
      "name": "UNION SELECT",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 95,
      "mode": "enforcing",
      "action": "block",
      "priority": 2,
      "pattern": "\\bunion\\b[\\s\\/*()+]*(all\\b[\\s\\/*()+]*)?\\bselect\\b"
    },
    {
      "id": "SQLI-003",
      "name": "Stacked query / DDL",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 3,
      "pattern": ";\\s*(drop|alter|truncate|insert|update|delete|create|exec|shutdown)\\b"
    },
    {
      "id": "SQLI-004",
      "name": "Comment terminator after quote",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 85,
      "mode": "enforcing",
      "action": "block",
      "priority": 4,
      "pattern": "['\"]\\s*(--|#|\\/\\*)"
    },
    {
      "id": "SQLI-005",
      "name": "Time/boolean blind functions",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 80,
      "mode": "enforcing",
      "action": "block",
      "priority": 5,
      "pattern": "\\b(sleep|benchmark|pg_sleep|waitfor\\s+delay|extractvalue|updatexml|load_file|information_schema)\\b"
    },
    {
      "id": "XSS-001",
      "name": "Script tag",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "xss",
      "score": 95,
      "mode": "enforcing",
      "action": "block",
      "priority": 6,
      "pattern": "<\\s*script\\b"
    },
    {
      "id": "XSS-002",
      "name": "Inline event handler",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "xss",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 7,
      "pattern": "\\bon(error|load|click|mouseover|focus|toggle|animationstart)\\s*="
    },
    {
      "id": "XSS-003",
      "name": "javascript: URL",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "xss",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 8,
      "pattern": "javascript\\s*:"
    },
    {
      "id": "XSS-004",
      "name": "Dangerous HTML element",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "xss",
      "score": 80,
      "mode": "enforcing",
      "action": "block",
      "priority": 9,
      "pattern": "<\\s*(iframe|object|embed|svg|img|body|math|details)\\b[^>]*>"
    },
    {
      "id": "PATH-001",
      "name": "Path traversal",
      "owasp": "A01:2021 Broken Access Control",
      "category": "unauthorized_access",
      "tag": "unauthorized_access",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 10,
      "pattern": "(\\.\\.\\/|\\.\\.\\\\|%2e%2e)"
    },
    {
      "id": "PATH-002",
      "name": "Sensitive file probe",
      "owasp": "A05:2021 Security Misconfiguration",
      "category": "unauthorized_access",
      "tag": "unauthorized_access",
      "score": 85,
      "mode": "enforcing",
      "action": "block",
      "priority": 11,
      "pattern": "(\\/etc\\/passwd|\\/proc\\/self|\\.env\\b|\\.git\\/|wp-config|boot\\.ini)"
    },
    {
      "id": "CMD-001",
      "name": "Shell metacharacters with command",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "command_injection",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 12,
      "pattern": "(;|\\||`|\\$\\()\\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\\b"
    },
    {
      "id": "XXE-001",
      "name": "XML external entity",
      "owasp": "A05:2021 Security Misconfiguration",
      "category": "other",
      "tag": "xxe",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 13,
      "pattern": "<\\s*!doctype[^>]*\\bsystem\\b|<\\s*!entity\\s+\\w+\\s+system"
    },
    {
      "id": "NOSQL-001",
      "name": "NoSQL operator injection",
      "owasp": "A03:2021 Injection",
      "category": "sql_injection",
      "tag": "sql_injection",
      "score": 85,
      "mode": "enforcing",
      "action": "block",
      "priority": 14,
      "pattern": "\"\\s*\\$(ne|gt|gte|lt|lte|regex|where|exists|in)\\s*\"\\s*:"
    },
    {
      "id": "SSTI-001",
      "name": "Server-side template injection",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "template_injection",
      "score": 80,
      "mode": "enforcing",
      "action": "block",
      "priority": 15,
      "pattern": "\\{\\{[^}]*\\b7\\s*\\*\\s*7\\b|<%=?[\\s\\S]{0,40}%>|\\{\\{[^}]*__(class|globals|builtins)__"
    },
    {
      "id": "JNDI-001",
      "name": "Log4Shell JNDI lookup",
      "owasp": "A06:2021 Vulnerable and Outdated Components",
      "category": "other",
      "tag": "log4shell",
      "score": 95,
      "mode": "enforcing",
      "action": "block",
      "priority": 16,
      "pattern": "\\$\\{\\s*jndi\\s*:\\s*(ldap|rmi|dns|http|iiop)"
    },
    {
      "id": "SSRF-001",
      "name": "Internal or metadata target",
      "owasp": "A10:2021 Server-Side Request Forgery",
      "category": "other",
      "tag": "ssrf",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 17,
      "pattern": "(https?:\\/\\/\\s*(127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|169\\.254\\.169\\.254|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+|172\\.(1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)|metadata\\.google\\.internal|file:\\/\\/|gopher:\\/\\/)"
    },
    {
      "id": "PROTO-001",
      "name": "Prototype pollution key",
      "owasp": "A08:2021 Software and Data Integrity Failures",
      "category": "other",
      "tag": "prototype_pollution",
      "score": 85,
      "mode": "enforcing",
      "action": "block",
      "priority": 18,
      "pattern": "(__proto__|constructor\\s*\\[\\s*prototype\\s*\\]|\\[\\s*\"prototype\"\\s*\\])"
    },
    {
      "id": "DESER-001",
      "name": "Serialized object payload",
      "owasp": "A08:2021 Software and Data Integrity Failures",
      "category": "other",
      "tag": "deserialization",
      "score": 90,
      "mode": "enforcing",
      "action": "block",
      "priority": 19,
      "pattern": "(rO0AB|aced0005|O:\\d+:\"[A-Za-z_\\\\]+\":\\d+:\\{|pickle\\.loads)"
    },
    {
      "id": "DATA-001",
      "name": "Card number in request",
      "owasp": "A02:2021 Cryptographic Failures",
      "category": "other",
      "tag": "sensitive_data",
      "score": 75,
      "mode": "enforcing",
      "action": "block",
      "priority": 20,
      "pattern": "\\b(4\\d{12}(\\d{3})?|5[1-5]\\d{14}|3[47]\\d{13}|6(011|5\\d{2})\\d{12})\\b"
    },
    {
      "id": "AUTH-001",
      "name": "Default credential pair",
      "owasp": "A07:2021 Identification and Authentication Failures",
      "category": "brute_force",
      "tag": "brute_force",
      "score": 80,
      "mode": "enforcing",
      "action": "block",
      "priority": 21,
      "pattern": "(user(name)?|login|email)=admin[^&]*&(pass(word)?|pwd)=(admin|password|123456|admin123)"
    },
    {
      "id": "HDR-001",
      "name": "Admin surface probe",
      "owasp": "A05:2021 Security Misconfiguration",
      "category": "unauthorized_access",
      "tag": "unauthorized_access",
      "score": 85,
      "mode": "enforcing",
      "action": "block",
      "priority": 22,
      "pattern": "\\/(actuator\\/(env|heapdump|beans)|server-status|\\.aws\\/credentials|\\.ssh\\/id_rsa|phpmyadmin|\\.DS_Store)"
    },
    {
      "id": "MAX-001",
      "name": "Single quote in input",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "other",
      "score": 35,
      "mode": "maximum",
      "action": "block",
      "priority": 23,
      "pattern": "'"
    },
    {
      "id": "MAX-002",
      "name": "Angle brackets in input",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "other",
      "score": 35,
      "mode": "maximum",
      "action": "block",
      "priority": 24,
      "pattern": "[<>]"
    },
    {
      "id": "MAX-003",
      "name": "Encoded special characters",
      "owasp": "A03:2021 Injection",
      "category": "other",
      "tag": "other",
      "score": 40,
      "mode": "maximum",
      "action": "block",
      "priority": 25,
      "pattern": "%(27|22|3c|3e|00|0a|0d)"
    },
    {
      "id": "MAX-004",
      "name": "Scanner user-agent",
      "owasp": "A05:2021 Security Misconfiguration",
      "category": "port_scanning",
      "tag": "port_scanning",
      "score": 60,
      "mode": "enforcing",
      "action": "block",
      "priority": 26,
      "pattern": "(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|hydra|wpscan)"
    }
  ],
  "coverage": {
    "generated_at": "2026-12-18T20:09:53.325Z",
    "rules_total": 26,
    "rules_enforcing": 22,
    "rules_max_mode": 4,
    "blocked": 26,
    "false_positives": 0,
    "benign_requests": 12,
    "live_blocked": 26,
    "live_total": 26,
    "owasp_categories": [
      "A01:2021 Broken Access Control",
      "A02:2021 Cryptographic Failures",
      "A03:2021 Injection",
      "A05:2021 Security Misconfiguration",
      "A06:2021 Vulnerable and Outdated Components",
      "A07:2021 Identification and Authentication Failures",
      "A08:2021 Software and Data Integrity Failures",
      "A10:2021 Server-Side Request Forgery"
    ]
  }
} as unknown as {
  generated_from: string;
  generated_at: string;
  rules: WafRuleSpec[];
  coverage: WafCoverage | null;
};
