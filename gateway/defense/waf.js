// Sentinel WAF rule engine. Pure functions, no dependencies.
// Each rule: id, owasp (OWASP Top 10 2021 category it covers), category (matches ingest attack
// categories), score (0-100), regex. `mode: maximum` rules only run in Max Protection.
export const RULES = [
  { id: 'SQLI-001', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 90, name: 'SQL tautology', re: /(\bor\b|\band\b|\|\||&&)\s*['"]?\s*\w*\s*['"]?\s*(=|like)\s*['"]?\s*\w*['"]?\s*(--|#|\/\*|$|\b)/i, needs: /('|")\s*(or|and)\s*['"]?\w+['"]?\s*=\s*['"]?\w+|\b(or|and)\s+\d+\s*=\s*\d+/i },
  { id: 'SQLI-002', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 95, name: 'UNION SELECT', re: /\bunion\b[\s\/*()+]*(all\b[\s\/*()+]*)?\bselect\b/i },
  { id: 'SQLI-003', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 90, name: 'Stacked query / DDL', re: /;\s*(drop|alter|truncate|insert|update|delete|create|exec|shutdown)\b/i },
  { id: 'SQLI-004', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 85, name: 'Comment terminator after quote', re: /['"]\s*(--|#|\/\*)/ },
  { id: 'SQLI-005', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 80, name: 'Time/boolean blind functions', re: /\b(sleep|benchmark|pg_sleep|waitfor\s+delay|extractvalue|updatexml|load_file|information_schema)\b/i },
  { id: 'XSS-001', owasp: 'A03:2021 Injection', category: 'other', tag: 'xss', score: 95, name: 'Script tag', re: /<\s*script\b/i },
  { id: 'XSS-002', owasp: 'A03:2021 Injection', category: 'other', tag: 'xss', score: 90, name: 'Inline event handler', re: /\bon(error|load|click|mouseover|focus|toggle|animationstart)\s*=/i },
  { id: 'XSS-003', owasp: 'A03:2021 Injection', category: 'other', tag: 'xss', score: 90, name: 'javascript: URL', re: /javascript\s*:/i },
  { id: 'XSS-004', owasp: 'A03:2021 Injection', category: 'other', tag: 'xss', score: 80, name: 'Dangerous HTML element', re: /<\s*(iframe|object|embed|svg|img|body|math|details)\b[^>]*>/i },
  { id: 'PATH-001', owasp: 'A01:2021 Broken Access Control', category: 'unauthorized_access', score: 90, name: 'Path traversal', re: /(\.\.\/|\.\.\\|%2e%2e)/i },
  { id: 'PATH-002', owasp: 'A05:2021 Security Misconfiguration', category: 'unauthorized_access', score: 85, name: 'Sensitive file probe', re: /(\/etc\/passwd|\/proc\/self|\.env\b|\.git\/|wp-config|boot\.ini)/i },
  { id: 'CMD-001', owasp: 'A03:2021 Injection', category: 'other', tag: 'command_injection', score: 90, name: 'Shell metacharacters with command', re: /(;|\||`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b/i },
  // Coverage added 2026-12-18. Every rule here has a payload in waf-rules.test.mjs that
  // proves it blocks, and an owasp field that names the OWASP Top 10 (2021) category it covers.
  { id: 'XXE-001', owasp: 'A05:2021 Security Misconfiguration', category: 'other', tag: 'xxe', score: 90, name: 'XML external entity', re: /<\s*!doctype[^>]*\bsystem\b|<\s*!entity\s+\w+\s+system/i },
  { id: 'NOSQL-001', owasp: 'A03:2021 Injection', category: 'sql_injection', score: 85, name: 'NoSQL operator injection', re: /"\s*\$(ne|gt|gte|lt|lte|regex|where|exists|in)\s*"\s*:/i },
  { id: 'SSTI-001', owasp: 'A03:2021 Injection', category: 'other', tag: 'template_injection', score: 80, name: 'Server-side template injection', re: /\{\{[^}]*\b7\s*\*\s*7\b|<%=?[\s\S]{0,40}%>|\{\{[^}]*__(class|globals|builtins)__/i },
  { id: 'JNDI-001', owasp: 'A06:2021 Vulnerable and Outdated Components', category: 'other', tag: 'log4shell', score: 95, name: 'Log4Shell JNDI lookup', re: /\$\{\s*jndi\s*:\s*(ldap|rmi|dns|http|iiop)/i },
  { id: 'SSRF-001', owasp: 'A10:2021 Server-Side Request Forgery', category: 'other', tag: 'ssrf', score: 90, name: 'Internal or metadata target', re: /(https?:\/\/\s*(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)|metadata\.google\.internal|file:\/\/|gopher:\/\/)/i },
  { id: 'PROTO-001', owasp: 'A08:2021 Software and Data Integrity Failures', category: 'other', tag: 'prototype_pollution', score: 85, name: 'Prototype pollution key', re: /(__proto__|constructor\s*\[\s*prototype\s*\]|\[\s*"prototype"\s*\])/i },
  { id: 'DESER-001', owasp: 'A08:2021 Software and Data Integrity Failures', category: 'other', tag: 'deserialization', score: 90, name: 'Serialized object payload', re: /(rO0AB|aced0005|O:\d+:"[A-Za-z_\\]+":\d+:\{|pickle\.loads)/ },
  { id: 'DATA-001', owasp: 'A02:2021 Cryptographic Failures', category: 'other', tag: 'sensitive_data', score: 75, name: 'Card number in request', re: /\b(4\d{12}(\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(011|5\d{2})\d{12})\b/ },
  { id: 'AUTH-001', owasp: 'A07:2021 Identification and Authentication Failures', category: 'brute_force', score: 80, name: 'Default credential pair', re: /(user(name)?|login|email)=admin[^&]*&(pass(word)?|pwd)=(admin|password|123456|admin123)/i },
  { id: 'HDR-001', owasp: 'A05:2021 Security Misconfiguration', category: 'unauthorized_access', score: 85, name: 'Admin surface probe', re: /\/(actuator\/(env|heapdump|beans)|server-status|\.aws\/credentials|\.ssh\/id_rsa|phpmyadmin|\.DS_Store)/i },

  // Rules that only matter in Max Protection (lower confidence, more false positives)
  { id: 'MAX-001', owasp: 'A03:2021 Injection', category: 'other', score: 35, name: 'Single quote in input', re: /'/, maxOnly: true },
  { id: 'MAX-002', owasp: 'A03:2021 Injection', category: 'other', score: 35, name: 'Angle brackets in input', re: /[<>]/, maxOnly: true },
  { id: 'MAX-003', owasp: 'A03:2021 Injection', category: 'other', score: 40, name: 'Encoded special characters', re: /%(27|22|3c|3e|00|0a|0d)/i, raw: true, maxOnly: true },
  { id: 'MAX-004', owasp: 'A05:2021 Security Misconfiguration', category: 'port_scanning', score: 60, name: 'Scanner user-agent', re: /(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|hydra|wpscan)/i, headerOnly: true, maxOnly: false },
];

export function normalize(s) {
  let out = String(s ?? '');
  for (let i = 0; i < 3; i++) { // decode up to 3 layers of URL encoding
    try { const d = decodeURIComponent(out.replace(/\+/g, ' ')); if (d === out) break; out = d; } catch { break; }
  }
  return out.replace(/\u0000/g, '').replace(/\s+/g, ' ');
}

export function inspect({ url = '', body = '', headers = {} }, mode = 'normal') {
  const raw = { url, body };
  const targets = [normalize(url), normalize(body)];
  // A few rules must see the bytes as they arrived: decoding first is exactly how an
  // encoded payload slips past an encoded-character rule.
  const rawTargets = [String(url ?? ''), String(body ?? '')];
  const ua = String(headers['user-agent'] ?? '');
  const matches = [];
  for (const rule of RULES) {
    if (rule.maxOnly && mode !== 'maximum') continue;
    const hay = rule.headerOnly ? [ua] : rule.raw ? rawTargets : targets;
    const hit = hay.some((t) => (rule.needs ? rule.needs.test(t) : rule.re.test(t)));
    if (hit) matches.push({ id: rule.id, name: rule.name, category: rule.category, tag: rule.tag ?? rule.category, score: rule.score });
  }
  const score = matches.reduce((m, x) => Math.max(m, x.score), 0);
  const top = matches.slice().sort((a, b) => b.score - a.score)[0];
  return { score, matches, attack: top ? top.tag : null, category: top ? top.category : null, raw };
}
