export const meta = {
  name: 'repo-security-audit',
  description: 'Security-Audit des ganzen Repos: Karte, 15 Reviewer (max. 1 parallel), 3 Validatoren pro P0/P1-Fund',
  whenToUse: 'Wird vom Skill repo-security-audit gestartet, mit args { root, reviewers, maxParallel, validators, focus }.',
  phases: [
    { title: 'Map', detail: 'ganzes Repo anschauen und in Review-Auftraege aufteilen' },
    { title: 'Review', detail: 'Reviewer suchen nur P0/P1-Sicherheitsluecken' },
    { title: 'Dedupe', detail: 'Duplikate nach Datei/Zeile und nach gleicher Ursache zusammenfuehren' },
    { title: 'Validate', detail: 'jeder Fund wird von mehreren unabhaengigen Agents geprueft' },
  ],
}

// ---------- Konfiguration (args vom Skill, sonst Standardwerte) ----------
let cfg = args
if (typeof cfg === 'string') {
  try { cfg = JSON.parse(cfg) } catch (e) { cfg = { root: cfg } }
}
if (!cfg || typeof cfg !== 'object') cfg = {}
const posInt = (v, d) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : d }

const ROOT = typeof cfg.root === 'string' && cfg.root.trim() ? cfg.root.trim() : '.'
const REVIEWERS = posInt(cfg.reviewers, 15)
const MAX_PARALLEL = posInt(cfg.maxParallel, 1)
const VALIDATORS = posInt(cfg.validators, 3)
const MAX_FINDINGS_PER_REVIEWER = posInt(cfg.maxFindingsPerReviewer, 8)
const FOCUS = typeof cfg.focus === 'string' ? cfg.focus.trim() : ''

// ---------- Parallelitaetslimit: nie mehr als MAX_PARALLEL Agents gleichzeitig ----------
// Gilt fuer ALLE Agents dieses Workflows (Map, Review und Validate).
function createLimiter(max) {
  let active = 0
  const queue = []
  const pump = () => {
    // Gruppen-Modus: eine neue Gruppe startet erst, wenn alle Agents der vorherigen fertig sind
    if (active > 0) return
    while (active < max && queue.length) {
      const job = queue.shift()
      active++
      Promise.resolve()
        .then(job.fn)
        .then(job.resolve, job.reject)
        .finally(() => { active--; pump() })
    }
  }
  return fn => new Promise((resolve, reject) => { queue.push({ fn, resolve, reject }); pump() })
}
const limit = createLimiter(MAX_PARALLEL)
let agentsStarted = 0
const run = (prompt, opts) => limit(() => { agentsStarted++; return agent(prompt, opts) })

// ---------- Gemeinsame Textbausteine ----------
const READ_ONLY = 'Work read-only: do not edit, create or delete files, do not install packages, do not run the application or its tests, and make no network requests. Reading files, searching (grep/glob) and read-only git commands (log, blame, show) are fine.'
// Der Skill legt Berichte und Rohdaten frueherer Laeufe unter .claude/security-audit/ ab.
// Die Agents sollen unabhaengig pruefen und nicht aus alten Berichten abschreiben.
const OLD_OUTPUT = 'Ignore everything under .claude/security-audit/ - that is the stored output of earlier audit runs, not part of the code base. Do not read it and do not take findings or verdicts from it; everything you report must come from the code itself.'
const NO_SECRETS = 'Never copy secret values (keys, passwords, tokens, connection strings) into your output: show at most the first 4 characters followed by "...".'
const SEVERITY = `P0 - Critical. Exploitable by an unauthenticated or low-privileged remote attacker without unusual preconditions, leading to: remote code execution; authentication bypass; account takeover; reading or modifying other users'/tenants' data at scale; SQL/NoSQL/command injection with data or system access; live production secrets (keys, passwords, tokens) committed in the repository. Must be fixed immediately.
P1 - High. A real, exploitable vulnerability with significant impact but some precondition (an authenticated account, a realistic configuration, user interaction): privilege escalation; IDOR on sensitive data; stored XSS; SSRF reaching internal services or cloud metadata; path traversal reading/writing arbitrary files; unsafe deserialization; missing authorization on admin or sensitive endpoints; broken crypto protecting passwords or tokens (unsalted MD5/SHA1 password hashes, hardcoded JWT secret, alg=none accepted); CI/CD injection that leaks secrets or lets outsiders run code.
NOT reportable (P2 and lower): missing security headers; verbose errors without secrets; theoretical issues without a concrete attack path; best-practice advice; outdated dependencies without a proven reachable vulnerable code path; DoS that needs large resources; issues only in tests, examples or dead code; self-XSS; missing rate limiting on its own.`

// Fallback-Blickwinkel, falls die Karte weniger Auftraege liefert als Reviewer vorgesehen sind
const FALLBACK_LENSES = [
  ['Injection', 'SQL/NoSQL/ORM raw queries, OS command execution, LDAP/XPath, server-side template injection, eval and dynamic code'],
  ['Authentication', 'login, password storage and reset, session and JWT handling, MFA, OAuth/OIDC flows'],
  ['Authorization and IDOR', 'missing access checks, object ownership checks, role checks, multi-tenant isolation on every route'],
  ['XSS and output encoding', 'unescaped output, dangerouslySetInnerHTML / v-html / |safe, markdown or HTML rendering of user content'],
  ['SSRF and outbound requests', 'user-controlled URLs, webhooks, URL/image fetchers, proxies, redirects followed server-side'],
  ['Files and paths', 'path traversal, file upload handling, archive extraction (zip slip), file download endpoints'],
  ['Deserialization and RCE', 'pickle/yaml/BinaryFormatter/Java/PHP deserialization, dynamic class or plugin loading, prototype pollution'],
  ['Secrets and cryptography', 'hardcoded credentials, keys and tokens; weak password hashing; static IVs; insecure randomness for tokens'],
  ['Sessions, CSRF and CORS', 'cookie flags, CSRF protection on state-changing endpoints, CORS with credentials and reflected origins'],
  ['API input handling', 'mass assignment, missing validation at trust boundaries, exposed GraphQL/RPC operations'],
  ['CI/CD and infrastructure', 'GitHub Actions / GitLab CI script injection, pull_request_target, Dockerfiles, IaC exposing services or secrets'],
  ['Business logic and race conditions', 'payment, quota or state-machine bypass, TOCTOU, double-spend'],
  ['Sensitive data exposure', 'secrets or personal data in logs, debug endpoints, exposed admin panels, stack traces containing secrets'],
  ['Redirects and auth flow abuse', 'open redirects inside login/OAuth flows, token leakage via redirects or referrer'],
  ['Dangerous configuration', 'debug mode in production config, default credentials, disabled TLS verification, permissive permissions'],
]

const VALIDATOR_LENSES = [
  { key: 'reachability', instruction: 'Re-trace the attack path yourself from scratch. Is the source really attacker-controlled? Is the code reachable in production (route registered, feature enabled, not test/example/dead code)? Does the data reach the sink in a form that can be exploited?' },
  { key: 'mitigations', instruction: 'Hunt for anything that stops the attack: framework auto-escaping or parameterization, validation or sanitization, type coercion, auth middleware/guards/policies applied globally or per route, allow-lists, proxy or config settings. Check the call sites and the configuration, not only the flagged function.' },
  { key: 'severity', instruction: 'Assume the issue exists and judge its rating strictly against the definitions: who can exploit it, with which preconditions, and what is the actual impact? Do not inflate the rating.' },
]
const lenses = Array.from({ length: VALIDATORS }, (_, j) => {
  const base = VALIDATOR_LENSES[j % VALIDATOR_LENSES.length]
  const round = Math.floor(j / VALIDATOR_LENSES.length)
  return round ? { key: `${base.key}-${round + 1}`, instruction: base.instruction } : base
})

// ---------- Schemas ----------
const MAP_SCHEMA = {
  type: 'object',
  properties: {
    overview: { type: 'string', description: 'Stack, components, entry points for untrusted input, trust boundaries, where authentication/authorization is enforced, data stores, secret handling. At most ~400 words.' },
    excluded: { type: 'array', items: { type: 'string' }, description: 'Paths deliberately left out (vendored, generated, build output, binaries) with a short reason' },
    assignments: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          title: { type: 'string', description: 'Short name of the assignment' },
          scope: { type: 'array', items: { type: 'string' }, description: 'Repo-relative paths or globs to review' },
          focus: { type: 'string', description: 'What to hunt for in this scope and why it is risky' },
        },
        required: ['title', 'scope', 'focus'],
      },
    },
  },
  required: ['overview', 'assignments'],
}

const FINDINGS_SCHEMA = {
  type: 'object',
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          title: { type: 'string', description: 'Short and specific, e.g. "SQL injection via search parameter in /api/orders"' },
          severity: { type: 'string', enum: ['P0', 'P1'] },
          category: { type: 'string', description: 'Vulnerability class with CWE if known, e.g. "SQL Injection (CWE-89)"' },
          file: { type: 'string', description: 'Repo-relative path of the vulnerable code' },
          line: { type: 'integer', description: 'Line of the sink / vulnerable statement' },
          attackPath: { type: 'string', description: 'Attacker-controlled source -> ... -> sink, with file:line references' },
          preconditions: { type: 'string', description: 'What the attacker needs: nothing, an account, a role, a specific configuration' },
          impact: { type: 'string', description: 'What the attacker gains' },
          fix: { type: 'string', description: 'Concrete remediation' },
        },
        required: ['title', 'severity', 'category', 'file', 'line', 'attackPath', 'preconditions', 'impact', 'fix'],
      },
    },
    reviewedPaths: { type: 'string', description: 'Briefly, what you actually read' },
  },
  required: ['findings', 'reviewedPaths'],
}

const VERDICT_SCHEMA = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: ['confirmed', 'refuted'] },
    severity: { type: 'string', enum: ['P0', 'P1', 'P2', 'P3'], description: 'The severity you would assign' },
    reasoning: { type: 'string', description: '2-5 sentences: what you checked and why you decided this way' },
    evidence: { type: 'string', description: 'file:line references you checked' },
  },
  required: ['verdict', 'severity', 'reasoning', 'evidence'],
}

const DEDUPE_SCHEMA = {
  type: 'object',
  properties: {
    duplicateGroups: {
      type: 'array',
      description: 'Only groups of two or more candidates that are the same vulnerability',
      items: {
        type: 'object',
        properties: {
          ids: { type: 'array', items: { type: 'string' }, description: 'Candidate ids, e.g. ["C03", "C07"]' },
          reason: { type: 'string', description: 'The shared root cause in one sentence' },
        },
        required: ['ids', 'reason'],
      },
    },
  },
  required: ['duplicateGroups'],
}

// ---------- Hilfsfunktionen ----------
const pad2 = n => String(n).padStart(2, '0')
const short = (s, n) => (s.length > n ? s.slice(0, n - 1) + '~' : s)
const ROOT_N = ROOT.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
function normPath(p) {
  let s = String(p || '').replace(/\\/g, '/').trim().toLowerCase()
  if (ROOT_N && ROOT_N !== '.' && s.startsWith(ROOT_N + '/')) s = s.slice(ROOT_N.length + 1)
  return s.replace(/^\.\//, '').replace(/^\/+/, '')
}
// Einheitliche, repo-relative Schreibweise fuer die Anzeige (Gross-/Kleinschreibung bleibt erhalten)
function displayPath(p) {
  let s = String(p || '').replace(/\\/g, '/').trim()
  if (ROOT_N && ROOT_N !== '.' && s.toLowerCase().startsWith(ROOT_N + '/')) s = s.slice(ROOT_N.length + 1)
  return s.replace(/^\.\//, '').replace(/^\/+/, '')
}
function categoryKey(c) {
  const m = String(c || '').match(/cwe-?\s*(\d+)/i)
  if (m) return 'cwe-' + m[1]
  return String(c || '').toLowerCase().replace(/\(.*?\)/g, '').replace(/[^a-z]/g, '')
}
const RANK = { P0: 0, P1: 1, P2: 2, P3: 3 }
const rankOf = s => (s in RANK ? RANK[s] : 3)

// =====================================================================
// 1) MAP: ganzes Repo anschauen und in REVIEWERS Auftraege aufteilen
// =====================================================================
phase('Map')
log(`Repo: ${ROOT} | ${REVIEWERS} Reviewer, max. ${MAX_PARALLEL} Agents gleichzeitig, ${VALIDATORS} Validatoren pro Fund`)

const mapPrompt = `You are mapping a repository for a security audit. Repository root: ${ROOT}
${READ_ONLY}
${OLD_OUTPUT}

Look at the whole repository: directory tree, languages and frameworks, build and deploy files, every entry point where untrusted input arrives (HTTP routes/controllers, GraphQL/RPC handlers, CLI arguments, queue/message consumers, webhooks, file parsers, scheduled jobs), authentication and authorization code, the data access layer, crypto and secret handling, CI/CD and infrastructure files.

Then split the security code review into exactly ${REVIEWERS} assignments for ${REVIEWERS} independent reviewers. Together the assignments must cover every security-relevant part of the repository. Combine both kinds:
- area assignments: one service, module, package or layer each, sized so that one reviewer can read it thoroughly;
- cross-cutting lens assignments for concerns that span areas, e.g. authorization across all routes, secrets and crypto across the repo, CI/CD and infrastructure.
Give large or high-risk areas (internet-facing handlers, auth, file handling, anything parsing untrusted data) more than one assignment instead of one huge one. Skip vendored dependencies, generated code, build output, lock files, binary assets and .claude/security-audit/, and list them under excluded. If the repository is small, use different lenses over the same code - every assignment must still have a distinct focus.
${FOCUS ? `\nThe user asked for special attention to: ${FOCUS}\n` : ''}
Return the overview and exactly ${REVIEWERS} assignments.`

const map = await run(mapPrompt, { label: 'map: ganzes Repo', phase: 'Map', schema: MAP_SCHEMA })
if (!map) log('Kartierung fehlgeschlagen - Reviewer arbeiten mit Blickwinkeln ueber das ganze Repo')

const overview = (map && map.overview) || 'No overview available - explore the repository as needed.'
let assignments = ((map && Array.isArray(map.assignments)) ? map.assignments : [])
  .filter(a => a && a.title && Array.isArray(a.scope) && a.scope.length)
if (assignments.length > REVIEWERS) {
  const dropped = assignments.slice(REVIEWERS).map(a => a.title)
  log(`Karte lieferte ${assignments.length} Auftraege, nur ${REVIEWERS} werden vergeben. Nicht vergeben: ${dropped.join('; ')}`)
  assignments = assignments.slice(0, REVIEWERS)
}
let padded = 0
while (assignments.length < REVIEWERS) {
  const [title, focus] = FALLBACK_LENSES[padded % FALLBACK_LENSES.length]
  assignments.push({ title: `${title} (ganzes Repo)`, scope: ['.'], focus })
  padded++
}
if (padded) log(`${padded} Auftraege mit festen Blickwinkeln ueber das ganze Repo ergaenzt`)

// =====================================================================
// 2) REVIEW: REVIEWERS Agents, nie mehr als MAX_PARALLEL gleichzeitig
// =====================================================================
phase('Review')

const reviewPrompt = (a, i) => `You are reviewer ${i + 1} of ${REVIEWERS} in a security audit of the repository at ${ROOT}.
${READ_ONLY}
${OLD_OUTPUT}

Repository overview from the mapping step:
${overview}

Your assignment: ${a.title}
Scope: ${a.scope.join(', ')}
Focus: ${a.focus}
${FOCUS ? `The user asked for special attention to: ${FOCUS}\n` : ''}You may follow code outside your scope to trace a data flow (middleware, helpers, configuration), but report only issues whose vulnerable code is in, or reached through, your scope.

Report ONLY P0 and P1 vulnerabilities, using these definitions:
${SEVERITY}

Before reporting a candidate:
1. Trace it concretely from an attacker-controlled source to the dangerous sink, naming the functions and files on the way.
2. Look for mitigations that would stop it: parameterization, framework escaping, validation, auth middleware/decorators/policies, allow-lists, configuration. If one applies, drop the candidate.
3. Make sure the code is reachable in production (registered route, used code path), not only tests, examples or dead code.
Report nothing you could not trace. An empty list is a valid and useful result - do not pad it. Report at most ${MAX_FINDINGS_PER_REVIEWER} findings; if you have more, keep the most severe.
${NO_SECRETS}`

const reviews = await parallel(assignments.map((a, i) => () =>
  run(reviewPrompt(a, i), { label: short(`review ${pad2(i + 1)}: ${a.title}`, 60), phase: 'Review', schema: FINDINGS_SCHEMA })))

const failedReviewers = reviews.map((r, i) => (r ? 0 : i + 1)).filter(Boolean)
if (failedReviewers.length) log(`Reviewer ohne Ergebnis: ${failedReviewers.join(', ')} - diese Bereiche sind NICHT abgedeckt`)

// Deduplizieren: gleiche Datei und nahe Zeile (oder gleiche Kategorie in der Naehe) = gleicher Fund
let rawCount = 0
const unique = []
reviews.forEach((r, i) => {
  if (!r || !Array.isArray(r.findings)) return
  let list = r.findings.filter(f => f && (f.severity === 'P0' || f.severity === 'P1'))
  if (list.length > MAX_FINDINGS_PER_REVIEWER) {
    log(`Reviewer ${i + 1} meldete ${list.length} Funde, nur die ersten ${MAX_FINDINGS_PER_REVIEWER} werden validiert`)
    list = list.sort((x, y) => rankOf(x.severity) - rankOf(y.severity)).slice(0, MAX_FINDINGS_PER_REVIEWER)
  }
  for (const f of list) {
    rawCount++
    const fileKey = normPath(f.file)
    const catKey = categoryKey(f.category)
    const line = Number(f.line) || 0
    const dup = unique.find(u => u.fileKey === fileKey &&
      (Math.abs(u.line - line) <= 5 || (u.catKey === catKey && Math.abs(u.line - line) <= 30)))
    if (dup) {
      if (!dup.reportedBy.includes(i + 1)) dup.reportedBy.push(i + 1)
      if (f.title !== dup.title && !dup.alsoReportedAs.includes(f.title)) dup.alsoReportedAs.push(f.title)
      if (rankOf(f.severity) < rankOf(dup.severity)) dup.severity = f.severity
      const loc = `${displayPath(f.file)}:${line}`
      if (line !== dup.line && !dup.relatedLocations.includes(loc)) dup.relatedLocations.push(loc)
      continue
    }
    unique.push({ ...f, file: displayPath(f.file), line, fileKey, catKey, reportedBy: [i + 1], alsoReportedAs: [], relatedLocations: [] })
  }
})
const codeMerged = rawCount - unique.length
unique.forEach((f, k) => { f.tmpId = 'C' + pad2(k + 1) })

// =====================================================================
// 2b) DEDUPE: gleiche Ursache an verschiedenen Stellen = ein Fund
// (z. B. einmal am Endpunkt und einmal im DB-Helper gemeldet)
// =====================================================================
phase('Dedupe')

const dedupePrompt = list => `You are removing duplicates from the candidate findings of a security audit of the repository at ${ROOT}. Several reviewers worked in parallel, so the same vulnerability may have been reported more than once: under different titles, at different lines, or at different points of the same data flow (e.g. once at the route handler and once at the database helper it calls).
${READ_ONLY}
${OLD_OUTPUT}

Candidates:
${list}

Group the candidates that are the SAME vulnerability: the same root cause, fixed by the same code change. Read the code where the descriptions alone are not enough to decide. Do NOT group findings that merely share a vulnerability class but sit in independent places that each need their own fix.
Return only groups with two or more ids; candidates you do not list stay as they are. Each id may appear in at most one group.`

// Gruppen des Agents defensiv anwenden: unbekannte oder mehrfach vergebene IDs ignorieren
function mergeGroups(cands, groups) {
  const byId = new Map(cands.map(c => [c.tmpId, c]))
  const used = new Set()
  for (const g of Array.isArray(groups) ? groups : []) {
    const ids = [...new Set(Array.isArray(g && g.ids) ? g.ids : [])]
    const members = ids.filter(id => byId.has(id) && !used.has(id)).map(id => byId.get(id))
    if (members.length < 2) continue
    members.forEach(m => used.add(m.tmpId))
    members.sort((x, y) => rankOf(x.severity) - rankOf(y.severity) || y.reportedBy.length - x.reportedBy.length)
    const [primary, ...rest] = members
    for (const r of rest) {
      r.reportedBy.forEach(n => { if (!primary.reportedBy.includes(n)) primary.reportedBy.push(n) })
      for (const t of [r.title, ...r.alsoReportedAs]) {
        if (t !== primary.title && !primary.alsoReportedAs.includes(t)) primary.alsoReportedAs.push(t)
      }
      for (const loc of [`${r.file}:${r.line}`, ...r.relatedLocations]) {
        if (loc !== `${primary.file}:${primary.line}` && !primary.relatedLocations.includes(loc)) primary.relatedLocations.push(loc)
      }
      r.mergedInto = primary.tmpId
    }
    primary.mergeReason = String(g.reason || '')
  }
  return cands.filter(c => !c.mergedInto)
}

let candidates = unique
if (unique.length >= 2) {
  const list = unique.map(f =>
    `${f.tmpId} [${f.severity}] ${f.title} | ${f.category} | ${f.file}:${f.line}` +
    (f.relatedLocations.length ? ` (also at ${f.relatedLocations.join(', ')})` : '') +
    `\n   attack path: ${f.attackPath}\n   fix: ${f.fix}`).join('\n')
  const dd = await run(dedupePrompt(list), { label: 'dedupe: Duplikate zusammenfuehren', phase: 'Dedupe', schema: DEDUPE_SCHEMA })
  if (dd) candidates = mergeGroups(unique, dd.duplicateGroups)
  else log('Inhaltlicher Duplikat-Abgleich fehlgeschlagen - nur der Abgleich nach Datei/Zeile wurde angewendet')
}
const semanticMerged = unique.length - candidates.length
candidates.sort((x, y) => rankOf(x.severity) - rankOf(y.severity) || x.fileKey.localeCompare(y.fileKey) || x.line - y.line)
candidates.forEach((f, k) => { f.id = 'F' + pad2(k + 1) })
log(`${rawCount} Meldungen -> ${candidates.length} eindeutige P0/P1-Kandidaten (${codeMerged} Duplikate nach Datei/Zeile, ${semanticMerged} nach gleicher Ursache zusammengefuehrt) -> ${candidates.length * VALIDATORS} Validierungs-Agents`)

// =====================================================================
// 3) VALIDATE: VALIDATORS unabhaengige Agents pro Kandidat (gleiches Limit)
// =====================================================================
phase('Validate')

const validatePrompt = (f, lens) => `You are validating ONE candidate finding from a security audit of the repository at ${ROOT}. Another agent reported it; your job is to try to prove it wrong.
${READ_ONLY}
${OLD_OUTPUT}

Candidate ${f.id}: ${f.title}
Reported severity: ${f.severity}
Category: ${f.category}
Location: ${f.file}:${f.line}${f.relatedLocations.length ? `\nSame issue also reported at: ${f.relatedLocations.join(', ')}` : ''}
Attack path as reported: ${f.attackPath}
Preconditions as reported: ${f.preconditions}
Impact as reported: ${f.impact}

Your lens: ${lens.instruction}

Read the actual code - do not trust the description. Answer "confirmed" only if you verified the attack path yourself and found no mitigation that stops it; if you are unsure, answer "refuted". Then give the severity you would assign (P0, P1, P2 or P3) using these definitions:
${SEVERITY}
${NO_SECRETS}`

const NEED = Math.floor(VALIDATORS / 2) + 1
function tally(f, votes) {
  const confirms = votes.filter(v => v && v.verdict === 'confirmed')
  const failed = votes.filter(v => !v).length
  const base = {
    id: f.id, title: f.title, category: f.category, file: f.file, line: f.line,
    reportedSeverity: f.severity, attackPath: f.attackPath, preconditions: f.preconditions,
    impact: f.impact, fix: f.fix, reportedBy: f.reportedBy, alsoReportedAs: f.alsoReportedAs,
    relatedLocations: f.relatedLocations, mergeReason: f.mergeReason || '',
    confirmations: `${confirms.length}/${VALIDATORS}`,
    votes: votes.map((v, j) => (v
      ? { lens: lenses[j].key, verdict: v.verdict, severity: v.severity, reasoning: v.reasoning, evidence: v.evidence }
      : { lens: lenses[j].key, verdict: 'failed' })),
  }
  if (confirms.length < NEED) {
    // Haetten die ausgefallenen Validatoren noch eine Mehrheit ergeben koennen? Dann nicht als widerlegt werten.
    return { ...base, outcome: confirms.length + failed >= NEED ? 'unverified' : 'refuted' }
  }
  // Schweregrad: Median der bestaetigenden Stimmen; bei Gleichstand der mildere Wert (keine Aufblaehung)
  const ranks = confirms.map(v => rankOf(v.severity)).sort((a, b) => a - b)
  const finalRank = ranks[Math.floor(ranks.length / 2)]
  return { ...base, finalSeverity: 'P' + finalRank, outcome: finalRank <= 1 ? 'confirmed' : 'downgraded' }
}

const results = candidates.length
  ? await parallel(candidates.map(f => () =>
      parallel(lenses.map(lens => () =>
        run(validatePrompt(f, lens), { label: short(`validate ${f.id} ${lens.key}`, 60), phase: 'Validate', schema: VERDICT_SCHEMA })))
        .then(votes => tally(f, votes))))
  : []
if (!candidates.length) log('Keine P0/P1-Kandidaten - Validierung uebersprungen')

const done = results.filter(Boolean)
const pick = o => done.filter(r => r.outcome === o)
const confirmed = pick('confirmed').sort((x, y) => rankOf(x.finalSeverity) - rankOf(y.finalSeverity))
const stats = {
  agentsStarted,
  rawFindings: rawCount,
  uniqueCandidates: candidates.length,
  duplicatesMerged: codeMerged + semanticMerged,
  confirmedP0: confirmed.filter(r => r.finalSeverity === 'P0').length,
  confirmedP1: confirmed.filter(r => r.finalSeverity === 'P1').length,
  refuted: pick('refuted').length,
  downgraded: pick('downgraded').length,
  unverified: pick('unverified').length,
  failedReviewers,
}
log(`Fertig: ${stats.confirmedP0} P0, ${stats.confirmedP1} P1 bestaetigt | ${stats.refuted} widerlegt, ${stats.downgraded} herabgestuft, ${stats.unverified} nicht validierbar | ${agentsStarted} Agents`)

const brief = r => ({ id: r.id, title: r.title, file: r.file, line: r.line, reportedSeverity: r.reportedSeverity,
  finalSeverity: r.finalSeverity, confirmations: r.confirmations, votes: r.votes })

return {
  config: { root: ROOT, reviewers: REVIEWERS, maxParallel: MAX_PARALLEL, validatorsPerFinding: VALIDATORS, focus: FOCUS },
  overview,
  excluded: (map && map.excluded) || [],
  assignments: assignments.map((a, i) => ({
    no: i + 1, title: a.title, scope: a.scope, focus: a.focus,
    completed: !!reviews[i], reviewedPaths: (reviews[i] && reviews[i].reviewedPaths) || '',
  })),
  stats,
  confirmed,
  unverified: pick('unverified'),
  downgraded: pick('downgraded').map(brief),
  refuted: pick('refuted').map(brief),
}
