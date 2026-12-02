// Sentinel WAF rule engine. Pure functions, no dependencies.
// Each rule: id, category (matches ingest attack categories), score (0-100), regex.
export const RULES = [
  { id: 'SQLI-001', category: 'sql_injection', score: 90, name: 'SQL tautology', re: /(\bor\b|\band\b|\|\||&&)\s*['"]?\s*\w*\s*['"]?\s*(=|like)\s*['"]?\s*\w*['"]?\s*(--|#|\/\*|$|\b)/i, needs: /('|")\s*(or|and)\s*['"]?\w+['"]?\s*=\s*['"]?\w+|\b(or|and)\s+\d+\s*=\s*\d+/i },
  { id: 'SQLI-002', category: 'sql_injection', score: 95, name: 'UNION SELECT', re: /\bunion\b[\s\/*()+]*(all\b[\s\/*()+]*)?\bselect\b/i },
  { id: 'SQLI-003', category: 'sql_injection', score: 90, name: 'Stacked query / DDL', re: /;\s*(drop|alter|truncate|insert|update|delete|create|exec|shutdown)\b/i },
  { id: 'SQLI-004', category: 'sql_injection', score: 85, name: 'Comment terminator after quote', re: /['"]\s*(--|#|\/\*)/ },
  { id: 'SQLI-005', category: 'sql_injection', score: 80, name: 'Time/boolean blind functions', re: /\b(sleep|benchmark|pg_sleep|waitfor\s+delay|extractvalue|updatexml|load_file|information_schema)\b/i },
  { id: 'XSS-001', category: 'other', tag: 'xss', score: 95, name: 'Script tag', re: /<\s*script\b/i },
  { id: 'XSS-002', category: 'other', tag: 'xss', score: 90, name: 'Inline event handler', re: /\bon(error|load|click|mouseover|focus|toggle|animationstart)\s*=/i },
  { id: 'XSS-003', category: 'other', tag: 'xss', score: 90, name: 'javascript: URL', re: /javascript\s*:/i },
  { id: 'XSS-004', category: 'other', tag: 'xss', score: 80, name: 'Dangerous HTML element', re: /<\s*(iframe|object|embed|svg|img|body|math|details)\b[^>]*>/i },
  { id: 'PATH-001', category: 'unauthorized_access', score: 90, name: 'Path traversal', re: /(\.\.\/|\.\.\\|%2e%2e)/i },
  { id: 'PATH-002', category: 'unauthorized_access', score: 85, name: 'Sensitive file probe', re: /(\/etc\/passwd|\/proc\/self|\.env\b|\.git\/|wp-config|boot\.ini)/i },
  { id: 'CMD-001', category: 'other', tag: 'command_injection', score: 90, name: 'Shell metacharacters with command', re: /(;|\||`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b/i },
  // Rules that only matter in Max Protection (lower confidence, more false positives)
  { id: 'MAX-001', category: 'other', score: 35, name: 'Single quote in input', re: /'/, maxOnly: true },
  { id: 'MAX-002', category: 'other', score: 35, name: 'Angle brackets in input', re: /[<>]/, maxOnly: true },
  { id: 'MAX-003', category: 'other', score: 40, name: 'Encoded special characters', re: /%(27|22|3c|3e|00|0a|0d)/i, maxOnly: true },
  { id: 'MAX-004', category: 'port_scanning', score: 60, name: 'Scanner user-agent', re: /(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|hydra|wpscan)/i, headerOnly: true, maxOnly: false },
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
  const ua = String(headers['user-agent'] ?? '');
  const matches = [];
  for (const rule of RULES) {
    if (rule.maxOnly && mode !== 'maximum') continue;
    const hay = rule.headerOnly ? [ua] : targets;
    const hit = hay.some((t) => (rule.needs ? rule.needs.test(t) : rule.re.test(t)));
    if (hit) matches.push({ id: rule.id, name: rule.name, category: rule.category, tag: rule.tag ?? rule.category, score: rule.score });
  }
  const score = matches.reduce((m, x) => Math.max(m, x.score), 0);
  const top = matches.slice().sort((a, b) => b.score - a.score)[0];
  return { score, matches, attack: top ? top.tag : null, category: top ? top.category : null, raw };
}
