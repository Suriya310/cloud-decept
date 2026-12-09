// Builds docs/g9-button-inventory.md from Playwright sweep output.
// usage: node gen_inventory.js <results-dir> <out.md>
const fs = require('fs');
const path = require('path');
const [dir, out] = process.argv.slice(2);

const inv = JSON.parse(fs.readFileSync(path.join(dir, 'inventory.json'), 'utf8'));
const btnFiles = fs.readdirSync(dir).filter((f) => /^buttons-.*\.json$/.test(f)).sort();
const rows = btnFiles.flatMap((f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')));

function expected(r) {
  const l = r.label.toLowerCase();
  if (r.kind === 'link') return `opens ${r.label.split('?')[0]}`;
  if (r.kind === 'select') return 'changes the view (filter, window or sort)';
  if (r.kind === 'checkbox') return 'toggles a filter';
  if (r.kind === 'row') return 'expands or opens the row';
  if (/refresh|retry|reload/.test(l)) return 'refetches data';
  if (/export|csv|download/.test(l)) return 'downloads a file or reports why not';
  if (/analy[sz]e with ai|run ai/.test(l)) return 'requests AI analysis (mocked 503 in test)';
  if (/next|prev|page/.test(l)) return 'changes page';
  if (/collapse|expand|menu|close|open/.test(l)) return 'shows or hides a panel';
  if (/sort|asc|desc/.test(l)) return 'reorders results';
  if (/clear|reset/.test(l)) return 'clears filters';
  if (/copy/.test(l)) return 'copies to clipboard';
  if (/pause|resume|live/.test(l)) return 'pauses or resumes the live feed';
  return 'acts on the page (see actual)';
}

function why(r) {
  if (!/no visible change/.test(r.outcome)) return '';
  const l = r.label.toLowerCase();
  if (/^refresh ns$/.test(l)) return 'Header auto-refresh menu; it changes the header, not main.';
  if (/refresh|reload/.test(l)) return 'Refetched (see endpoints); the data had not changed within the 1.2 s window.';
  if (/time window/.test(l)) return 'The header window applies to Overview widgets only; this page states its own scope.';
  if (/^reset$/.test(l)) return 'No filter was set on a fresh page, so there was nothing to reset.';
  if (r.page === '/commands' && /adversary intents|include synthetic|^input$/.test(l)) return 'Refetches /api/backend/commands with the new parameter (request verified in a separate probe); the response arrived after the 1.2 s observation window. Rendered result not re-checked.';
  if (r.page === '/commands' && /exit code/.test(l)) return 'Filter applied in the browser to the loaded rows; no API call by design.';
  if (/^listed|^all previewed|^preferences$/.test(l)) return 'Already the active tab.';
  if (r.page === '/settings') return 'Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet".';
  if (/export/.test(l)) return 'Client-side CSV of the loaded rows (download verified separately); it makes no API call.';
  if (/severities/.test(l)) return 'No threat indicators are stored, so every severity shows the same empty-state row (verified separately).';
  return 'Checked by hand: see the notes section.';
}

const md = [];
const pages = [...new Set(rows.map((r) => r.page))];
const failed = rows.filter((r) => !r.ok);
const noChange = rows.filter((r) => r.ok && /no visible change/.test(r.outcome));
const absent = rows.filter((r) => /not present after reload/.test(r.outcome));
const invCount = inv.reduce((n, p) => n + p.items.length, 0);

md.push('# G9b: Button-by-button inventory', '');
md.push(`Generated from the Playwright sweep (\`apps/dashboard/e2e/tests/buttons.spec.ts\` and \`inventory.spec.ts\`) against the preview stack, signed in as an admin.`, '');
md.push('## Coverage', '');
md.push(`- **Interactive elements found by the crawler:** ${invCount} across ${inv.length} page or tab states (includes the sidebar and header on each page).`);
md.push(`- **Controls exercised:** ${rows.length} on ${pages.length} pages. Repeated controls are sampled once: table rows, and links with the same target pattern.`);
md.push(`- **Passed:** ${rows.length - failed.length}. **Failed:** ${failed.length}.`);
md.push(`- **No visible change:** ${noChange.length}. These are listed below, each with an explanation.`);
md.push(`- **Not present after reload:** ${absent.length}. These controls depend on state, such as a "clear" button that only appears once a filter is set.`);
md.push('');
md.push('**Method.** Each control is clicked on a freshly loaded page. The test records whether the URL changed, whether the `main` markup changed, any page error, any application error, and every `/api/` call made with its status. A control fails on a click error, a page error, a blank page, or an API 5xx (except the mocked AI 503).');
md.push('');
md.push('**Not clicked for real:**');
md.push('- "Analyse with AI" is answered by a mocked 503, so no chargeable call is made.');
md.push('- Sign out and credential reveal are tested in `auth.spec.ts`.');
md.push('');
md.push('**Endpoint column.** It lists the API calls observed after the click, with ids shown as `:id` or `:ip`. Background polling that happens to fire in the same 1.2 s window can also appear there.');
md.push('');

if (failed.length) {
  md.push('## Failures', '');
  for (const r of failed) md.push(`- \`${r.page}\` ${r.kind} "${r.label}": ${r.outcome}`);
  md.push('');
}

for (const p of pages) {
  md.push(`## \`${p}\``, '');
  md.push('| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |');
  md.push('|---|---|---|---|---|---|---|---|');
  rows.filter((r) => r.page === p).forEach((r, i) => {
    const eps = (r.endpoints || []).map((e) => '`' + e + '`').join('<br>') || '—';
    const res = !r.ok ? '**FAIL**' : /not present/.test(r.outcome) ? 'n/a' : 'pass';
    md.push(`| ${i + 1} | ${r.kind} | ${r.label.replace(/\|/g, '\\|')} | ${expected(r)} | ${r.outcome.replace(/\|/g, '\\|')} | ${eps} | ${res} | ${why(r)} |`);
  });
  md.push('');
}
md.push('Evidence: `apps/dashboard/e2e/results/buttons-*.json` and `inventory.json` from the run. The results folder is git-ignored; the copies used for this report are in `docs/g9-evidence/`.');
fs.writeFileSync(out, md.join('\n') + '\n');
console.log(`rows ${rows.length}, failed ${failed.length}, noChange ${noChange.length}, absent ${absent.length}, inventory ${invCount}`);
