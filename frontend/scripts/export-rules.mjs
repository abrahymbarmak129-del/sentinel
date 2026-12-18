// Generates frontend/src/lib/wafRules.ts from the gateway's real rule engine.
//
// The console used to read its "Active Rules" number from the waf_rules table, which was
// empty, so the page said "0 rules" while the gateway was blocking with XSS-001. The rule set
// that actually runs lives in gateway/defense/waf.js, so that file is the source of truth and
// this script copies it into the bundle. Run it after any rule change:
//
//   node frontend/scripts/export-rules.mjs
//
// It also folds in docs/waf-rule-coverage.json (written by gateway/defense/waf-rules.test.mjs)
// so the page can show how many rules were proven to block.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULES } from '../../gateway/defense/waf.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '../..');

const coveragePath = path.join(repo, 'docs', 'waf-rule-coverage.json');
const coverage = fs.existsSync(coveragePath)
  ? JSON.parse(fs.readFileSync(coveragePath, 'utf8'))
  : null;

const rules = RULES.map((r, index) => ({
  id: r.id,
  name: r.name,
  owasp: r.owasp ?? 'Unmapped',
  category: r.category,
  tag: r.tag ?? r.category,
  score: r.score,
  mode: r.maxOnly ? 'maximum' : 'enforcing',
  action: 'block',
  priority: index + 1,
  pattern: r.re ? String(r.re.source) : null,
}));

const payload = {
  generated_from: 'gateway/defense/waf.js',
  generated_at: new Date().toISOString(),
  rules,
  coverage: coverage
    ? {
        generated_at: coverage.generated_at,
        rules_total: coverage.rules_total,
        rules_enforcing: coverage.rules_enforcing,
        rules_max_mode: coverage.rules_max_mode,
        blocked: coverage.blocked,
        false_positives: coverage.false_positives,
        benign_requests: coverage.benign_requests,
        live_blocked: coverage.live_blocked ?? null,
        live_total: coverage.live ? coverage.live.length : null,
        owasp_categories: coverage.owasp_categories,
      }
    : null,
};

const out = path.join(repo, 'frontend', 'src', 'lib', 'wafRules.ts');
const banner = `// GENERATED FILE. Do not edit by hand.\n// Source of truth: gateway/defense/waf.js — regenerate with \`node frontend/scripts/export-rules.mjs\`.\n`;
fs.writeFileSync(
  out,
  `${banner}\nexport interface WafRuleSpec {\n  id: string;\n  name: string;\n  owasp: string;\n  category: string;\n  tag: string;\n  score: number;\n  mode: 'enforcing' | 'maximum';\n  action: string;\n  priority: number;\n  pattern: string | null;\n}\n\nexport interface WafCoverage {\n  generated_at: string;\n  rules_total: number;\n  rules_enforcing: number;\n  rules_max_mode: number;\n  blocked: number;\n  false_positives: number;\n  benign_requests: number;\n  live_blocked: number | null;\n  live_total: number | null;\n  owasp_categories: string[];\n}\n\nexport const WAF_RULE_SET = ${JSON.stringify(payload, null, 2)} as unknown as {\n  generated_from: string;\n  generated_at: string;\n  rules: WafRuleSpec[];\n  coverage: WafCoverage | null;\n};\n`
);

console.log(`wrote ${out}: ${rules.length} rules (${rules.filter((r) => r.mode === 'enforcing').length} enforcing), coverage ${coverage ? `${coverage.blocked}/${coverage.rules_total}` : 'missing'}`);
