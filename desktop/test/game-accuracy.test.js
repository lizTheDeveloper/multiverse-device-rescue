// The city shows only what the scan supports (audit report-desktop, controller
// rulings 1-6). Shapes follow rescue/serialize.py: each module has name,
// category, status, error, supported, unsupported_reason, findings.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const load = async () => ({
  ...(await import('../renderer/game/findings-to-city.js')),
  ...(await import('../renderer/game/signals.js')),
  ...(await import('../renderer/game/progress.js')),
  ...(await import('../renderer/game/ledger.js')),
  ...(await import('../renderer/game/clues.js')),
  ...(await import('../renderer/game/views/map.js')),
  ...(await import('../renderer/game/views/district.js')),
  ...(await import('../renderer/game/views/hud.js')),
  ...(await import('../renderer/game/views/briefing.js')),
  ...(await import('../renderer/game/views/deck.js')),
  ...(await import('../renderer/game/views/signal.js')),
});
const NOW = '2026-10-23T12:00:00Z';
const scout = () => '';
const mod = (name, category, findings, extra = {}) => ({ name, category, status: 'ok', error: null, supported: true, unsupported_reason: null, findings, ...extra });
const doc = (...modules) => ({ schema_version: 1, platform: 'darwin', modules });
// Four beaconing findings: one module, one code, no path (the audit's scan.json
// shape for ai_worm_network). They merge into one mission, which named only the
// first destination.
const beacon = (ip, i) => ({ title: `${i ? 'node' : '2.1.301'} keeps checking in with an unknown server`,
  description: `The program connects to ${ip}:443 again and again at regular intervals.`, severity: 'warning', category: 'network',
  code: 'security.ai_worm_network.beaconing_detected',
  data: { check: 'beaconing_detected', confidence: i % 2 ? 'medium' : 'high', pid: 3328 + i, process: i ? 'node' : '2.1.301', dest: `${ip}:443`, binary: null, interval_seconds: 5 } });
const IPS = ['10.0.0.5', '10.0.0.6', '10.0.0.7', '34.149.66.165'];
const beaconDoc = () => doc(mod('ai_worm_network', 'network', IPS.map(beacon)));

// --- 1. Grouping ------------------------------------------------------------

test('a merged mission keeps every finding, each with what sets it apart', async () => {
  const v = await load();
  const city = v.findingsToCity(beaconDoc());
  const wires = city.districts.find((d) => d.id === 'wires');
  assert.strictEqual(wires.missions.length, 1);
  const m = wires.missions[0];
  assert.strictEqual(m.items.length, 4);
  for (const ip of IPS) assert.ok(m.items.some((it) => it.detail.includes(ip)), `item for ${ip}`);
  assert.ok(m.items.every((it) => !it.detail.includes('interval')), 'what they share is not a detail');
});

test('the briefing lists every merged finding with its detail', async () => {
  const v = await load();
  const m = v.findingsToCity(beaconDoc()).districts.find((d) => d.id === 'wires').missions[0];
  const html = v.renderBriefing({ mission: m, status: 'open', controlsHtml: '', scout, busy: false, wantsSafety: false, learned: null, note: null });
  for (const ip of IPS) assert.ok(html.includes(ip), `briefing shows ${ip}`);
  assert.match(html, /4 FOUND/);
});

test('the signal row says how many, and its panel and clues cover every merged finding', async () => {
  const v = await load();
  // The audit's scan.json shape for chrome_extensions broad_permissions.
  const exts = ['OneTab', 'Grammarly', 'Honey', 'Dark Reader'].map((name) => ({
    title: `Extension with broad permissions: ${name}`, description: `The extension '${name}' asks for wide access to your browsing data.`,
    severity: 'warning', category: 'security', code: 'security.chrome_extensions.broad_permissions',
    data: { check: 'broad_permissions', extension: name, permissions: ['activeTab', 'tabs'] } }));
  const city = v.findingsToCity(doc(mod('chrome_extensions', 'security', exts)));
  const sigs = v.buildSignals(city, v.emptyDeck());
  const sig = sigs.find((x) => x.missionId);
  assert.strictEqual(sig.findings.length, 4);
  assert.strictEqual(sig.title, 'Extension with broad permissions: OneTab (and 3 more)', 'the title doesn’t pass for one extension');
  assert.match(v.signalRow(sig), /4 FOUND/);
  const clues = v.cluesForAll(sig.findings);
  const what = clues.find((c) => c.kind === 'what');
  for (const name of ['OneTab', 'Grammarly', 'Honey', 'Dark Reader']) assert.ok(what.lines.some((l) => l.includes(name)), `what clue names ${name}`);
  const panel = v.renderSignalPanel({ signal: sig, clues, scout });
  for (const name of ['OneTab', 'Grammarly', 'Honey', 'Dark Reader']) assert.ok(panel.includes(name), `panel names ${name}`);
});

test('every count agrees: HUD, district badges and rows all count findings', async () => {
  const v = await load();
  const city = v.findingsToCity(doc(
    mod('ai_worm_network', 'network', IPS.map(beacon)),
    mod('open_ports_scan', 'network', [{ title: 'A port is open', severity: 'critical', category: 'network', code: 'network.open_ports_scan.open', data: { port: 22 } }]),
  ));
  assert.strictEqual(city.totals.warning, 4);
  assert.strictEqual(city.totals.critical, 1);
  const wires = city.districts.find((d) => d.id === 'wires');
  const badges = v.districtBadges(wires);
  assert.match(badges, /4 WARNING/);
  assert.match(badges, /1 CRITICAL/);
  const hud = v.renderHud({ title: 'T', city, progress: v.emptyProgress() });
  assert.match(hud, /<b>4<\/b> <small>WARNING/);
  assert.match(hud, /<b>5<\/b> <small>TO DO/, 'TO DO counts findings too, not missions');
  const screen = v.renderDistrict({ district: wires, progress: v.emptyProgress(), scout });
  assert.match(screen, /4 FOUND/);
});

// --- 2. RECLAIMED needs a re-check ----------------------------------------

const cityWith = (...ms) => ({ districts: [{ id: 'gatehouse', name: 'G', status: 'clear', missions: ms, notes: [], fog: [], checksRan: 1 }] });
const mission = (id, module = 'm') => ({ id, module, marked: false, districtId: 'gatehouse', title: id.toUpperCase(), severity: 'warning', findings: [{}] });

test('gone from a later full scan is "no longer seen": not reclaimed, not green, no count', async () => {
  const v = await load();
  let { progress } = v.reconcile(v.emptyProgress(), cityWith(mission('a')), new Set(['m']), NOW);
  ({ progress } = v.reconcile(progress, cityWith(), new Set(['m']), NOW));
  assert.strictEqual(v.isConfirmed(progress, 'a', progress.missions.a), false);
  assert.strictEqual(v.countReclaimed(progress), 0);
  const d = cityWith().districts[0];
  assert.deepStrictEqual(v.reclaimedIn(progress, d), []);
  assert.deepStrictEqual(v.goneIn(progress, d).map((r) => r.id), ['a']);
  const screen = v.renderDistrict({ district: d, progress, scout });
  assert.match(screen, /NO LONGER SEEN/);
  assert.doesNotMatch(screen, /RECLAIMED|badge safe/);
  assert.doesNotMatch(v.districtBadges(d, v.reclaimedIn(progress, d).length), /RECLAIMED/);
});

// progress.js validMissions before this branch: what an older build accepts.
const OLD_STATUSES = new Set(['open', 'later', 'yours', 'reclaimed']);
const oldValidMissions = (m) => !!m && typeof m === 'object' && !Array.isArray(m) && Object.values(m).every((r) => r && OLD_STATUSES.has(r.status));

test('saved state stays readable by an older build: no new status, and confirmed:false beats deck.confirmed', async () => {
  const v = await load();
  let { progress } = v.reconcile(v.emptyProgress(), cityWith(mission('a'), mission('b')), new Set(['m']), NOW);
  ({ progress } = v.reconcile(progress, cityWith(), new Set(['m']), NOW));
  ({ progress } = v.reconcile(progress, cityWith(), new Set(['m']), NOW, new Set(['m'])));
  assert.ok(oldValidMissions(JSON.parse(JSON.stringify(progress)).missions), 'an older build would keep this progress');
  assert.deepStrictEqual([progress.missions.a.status, progress.missions.a.confirmed], ['reclaimed', false]);
  const withDeck = { ...progress, deck: { ...v.emptyDeck(), confirmed: { a: NOW } } };
  assert.strictEqual(v.isConfirmed(withDeck, 'a', withDeck.missions.a), false);
  assert.strictEqual(v.countReclaimed(withDeck), 0);
  const d = cityWith().districts[0];
  assert.deepStrictEqual(v.goneIn(withDeck, d).map((r) => r.id), ['a', 'b']);
});

test('a re-check of that check that no longer finds it: reclaimed, confirmed', async () => {
  const v = await load();
  let { progress } = v.reconcile(v.emptyProgress(), cityWith(mission('a'), mission('b', 'other')), new Set(['m', 'other']), NOW);
  ({ progress } = v.reconcile(progress, cityWith(), new Set(['m', 'other']), NOW, new Set(['m'])));
  assert.strictEqual(v.isConfirmed(progress, 'a', progress.missions.a), true);
  assert.strictEqual(v.isConfirmed(progress, 'b', progress.missions.b), false, 'b’s check was not the one re-checked');
  assert.strictEqual(v.countReclaimed(progress), 1);
});

test('a check that errored or could not run later: neither reclaimed nor no longer seen', async () => {
  const v = await load();
  let { progress } = v.reconcile(v.emptyProgress(), cityWith(mission('a')), new Set(['m']), NOW);
  const errored = doc(mod('m', 'security', [], { status: 'error', error: 'timed out' }));
  ({ progress } = v.reconcile(progress, cityWith(), v.ranOkModules(errored), NOW, v.ranOkModules(errored)));
  assert.strictEqual(progress.missions.a.status, 'open');
  const d = cityWith().districts[0];
  assert.deepStrictEqual([v.reclaimedIn(progress, d).length, v.goneIn(progress, d).length], [0, 0]);
});

test('a saved reclaimed record with no confirmation reads as no longer seen, and the store is not rewritten', async () => {
  const v = await load();
  const stored = { version: 3, missions: { a: { status: 'reclaimed', module: 'm', districtId: 'gatehouse', title: 'A', updatedAt: NOW },
    b: { status: 'reclaimed', module: 'm', districtId: 'gatehouse', title: 'B', updatedAt: NOW } }, lessons: {},
  deck: { ...v.emptyDeck(), confirmed: { b: NOW } } };
  const raw = JSON.stringify(stored);
  const s = { getItem: () => raw, setItem() { throw new Error('no write on read'); } };
  const p = v.loadProgress(s);
  assert.deepStrictEqual(p.missions, stored.missions, 'history kept as it was');
  const d = cityWith().districts[0];
  assert.deepStrictEqual(v.reclaimedIn(p, d).map((r) => r.id), ['b'], 'only the re-check-confirmed one is reclaimed');
  assert.deepStrictEqual(v.goneIn(p, d).map((r) => r.id), ['a']);
  assert.strictEqual(v.countReclaimed(p), 1);
  // An unconfirmed one that shows up again isn't "something you fixed came back".
  const { cameBack } = v.reconcile(p, cityWith(mission('a'), mission('b')), new Set(['m']), NOW);
  assert.deepStrictEqual(cameBack, ['b']);
});

test('a district holding only marked findings is not warn or hot, and Scout doesn’t point at it', async () => {
  const v = await load();
  const { mapScoutLine } = await import('../renderer/game/scout-lines.js');
  const marked = { title: 'Marked as yours: ai.example', severity: 'info', category: 'security', code: 'security.launch_agents_audit.unsigned',
    data: { plist: '/a.plist', marked_by_user: true, original_severity: 'warning', known_item_id: 'k' } };
  const city = v.findingsToCity(doc(mod('launch_agents_audit', 'security', [marked])));
  const gate = city.districts.find((d) => d.id === 'gatehouse');
  assert.ok(!['warn', 'hot'].includes(gate.status), gate.status);
  assert.doesNotMatch(mapScoutLine(city), /Gatehouse/);
  assert.doesNotMatch(v.districtBadges(gate), /NOTHING FOUND/, 'something was found: the person marked it');
  assert.doesNotMatch(v.districtLine(gate), /Nothing found/);
});

// --- 3. Fog -------------------------------------------------------------------

test('a district with a check that couldn’t run is never secured, 100% or a clean sweep', async () => {
  const v = await load();
  const d = doc(mod('ok_mod', 'security', []), mod('bad_mod', 'security', [], { status: 'error', error: 'timed out' }));
  const city = v.findingsToCity(d);
  const sigs = v.buildSignals(city, v.emptyDeck());
  const i = v.cityIntegrity(city, sigs);
  assert.ok(!i.securedIds.has('gatehouse'));
  assert.notStrictEqual(i.percent, 100);
  const prev = v.recordSweep(v.emptyDeck(), { checks: 1, critical: 1, warning: 0, info: 0, fog: 0, checked: 1, secured: 0 }, NOW).deck;
  const r = v.recordSweep(prev, v.sweepCounts(d, city, i), NOW);
  assert.strictEqual(r.clean, false);
  assert.strictEqual(r.points, 0);
});

test('a district where no check could run keeps the reading under 100% and the sweep from being clean', async () => {
  const v = await load();
  const d = doc(mod('ok_mod', 'security', []), mod('bad_mod', 'performance', [], { status: 'error', error: 'timed out' }));
  const city = v.findingsToCity(d);
  const i = v.cityIntegrity(city, v.buildSignals(city, v.emptyDeck()));
  assert.deepStrictEqual([i.secured, i.checked, i.percent], [1, 2, 50]);
  const prev = v.recordSweep(v.emptyDeck(), { checks: 1, critical: 1, warning: 0, info: 0, fog: 0, checked: 1, secured: 0 }, NOW).deck;
  assert.strictEqual(v.recordSweep(prev, v.sweepCounts(d, city, i), NOW).clean, false);
});

test('a partial district says some checks couldn’t run, not the generic blurb', async () => {
  const v = await load();
  const city = v.findingsToCity(doc(mod('ok_mod', 'security', []), mod('bad_mod', 'security', [], { supported: false, unsupported_reason: 'Needs permission.' })));
  const gate = city.districts.find((x) => x.id === 'gatehouse');
  assert.strictEqual(gate.status, 'partial');
  const line = v.districtLine(gate);
  assert.notStrictEqual(line, gate.blurb);
  assert.match(line, /couldn’t/);
});

// --- 4. Plain view summary ---------------------------------------------------

test('the list summary counts a held critical: never "Nothing on your list" with one shown', () => {
  const ClearList = require('../renderer/clear-list.js');
  const said = ClearList.summaryFor(0, 1, 6);
  assert.doesNotMatch(said, /Nothing on your list/);
  assert.match(said, /^1 thing on your list, and 5 good-to-know notes/);
  const app = fs.readFileSync(path.join(__dirname, '..', 'renderer', 'app.js'), 'utf8');
  assert.match(app, /ClearList\.summaryFor\(listCount, heldOnList, total\)/);
});

// --- 5. Marked findings ------------------------------------------------------

test('marked findings are counted apart from CRITICAL and WARNING, and shown as marked', async () => {
  const v = await load();
  const marked = { title: 'Marked as yours: ai.example', severity: 'info', category: 'security', code: 'security.launch_agents_audit.unsigned',
    data: { plist: '/a.plist', marked_by_user: true, original_severity: 'warning', known_item_id: 'k' } };
  const open = { title: 'Unsigned', severity: 'warning', category: 'security', code: 'security.launch_agents_audit.unsigned', data: { plist: '/b.plist' } };
  const city = v.findingsToCity(doc(mod('launch_agents_audit', 'security', [marked, open])));
  assert.deepStrictEqual([city.totals.warning, city.totals.marked], [1, 1]);
  const gate = city.districts.find((d) => d.id === 'gatehouse');
  const badges = v.districtBadges(gate);
  assert.match(badges, /1 WARNING/);
  assert.match(badges, /1 MARKED/);
  assert.match(v.renderHud({ title: 'T', city, progress: v.emptyProgress() }), /<b>1<\/b> <small>MARKED/);
});

test('a marked finding with no original severity is not promoted to warning', async () => {
  const v = await load();
  const marked = { title: 'Marked as yours', severity: 'info', category: 'security', code: 'security.x.y', data: { plist: '/a', marked_by_user: true } };
  const city = v.findingsToCity(doc(mod('x', 'security', [marked])));
  assert.deepStrictEqual([city.totals.warning, city.totals.critical, city.totals.marked], [0, 0, 1]);
  const gate = city.districts.find((d) => d.id === 'gatehouse');
  assert.ok(!gate.missions.some((m) => m.severity === 'warning' || m.severity === 'critical'));
  assert.doesNotMatch(v.districtBadges(gate), /WARNING/);
});

// --- 6. Lower items ------------------------------------------------------------

test('the maker clue keeps the location note', async () => {
  const v = await load();
  const clues = v.cluesFor({ made_by: [{ subject: '/tmp/x', name: 'Unknown maker', verified: false, how: 'unsigned', location_note: 'Runs from /tmp, a temporary folder any program can write to.' }] });
  assert.ok(clues.find((c) => c.kind === 'maker').lines.some((l) => l.includes('Runs from /tmp')));
});

test('dates read in plain words, and module ids never reach the screen', async () => {
  const v = await load();
  const when = v.cluesFor({ data: { first_seen: '2026-10-01T08:30:00Z' } }).find((c) => c.kind === 'when');
  assert.doesNotMatch(when.lines[0], /2026-10-01|T08/);
  assert.match(when.lines[0], /1 October 2026/);
  const iso = { title: '7 new listening port(s) since 2026-10-10T18:44:55+00:00', severity: 'warning', category: 'security',
    code: 'security.security_baseline_diff.new_listening_port', description: 'Not present at the baseline taken 2026-10-10T18:44:55+00:00.', data: {} };
  const shown = v.findingsToCity(doc(mod('security_baseline_diff', 'security', [iso]))).districts.find((d) => d.id === 'gatehouse').missions[0];
  assert.strictEqual(shown.title, '7 new listening port(s) since 10 October 2026, 18:44 UTC');
  assert.doesNotMatch(shown.description, /2026-10-10T/);
  const city = v.findingsToCity(doc(mod('ok_mod', 'security', []), mod('launch_agents_audit', 'security', [], { status: 'error', error: 'timed out' })));
  const gate = city.districts.find((d) => d.id === 'gatehouse');
  const screen = v.renderDistrict({ district: gate, progress: v.emptyProgress(), scout });
  assert.doesNotMatch(screen, /launch_agents_audit/);
  assert.match(screen, /Launch agents audit/);
  const app = fs.readFileSync(path.join(__dirname, '..', 'renderer', 'app.js'), 'utf8');
  assert.doesNotMatch(app, /<strong>\$\{escapeHtml\(mod\.name\)\}<\/strong>/, 'the plain list names the check in words');
});

test('drills sit apart from real signals and never make the board look busy', async () => {
  const v = await load();
  const drill = { id: 'drill:x', kind: 'drill', severity: 'warning', title: 'Practice thing', districtId: 'gatehouse', drill: { id: 'x' } };
  const html = v.renderDeck({ title: 'T', rank: { name: 'R' }, lastSweep: null, items: [], drills: [drill] });
  assert.match(html, /CLEAR BOARD/, 'only a drill: the board is still clear of real signals');
  assert.doesNotMatch(html, /INVESTIGATE NEXT/);
  const queue = html.split('class="queue"')[1] || '';
  assert.doesNotMatch(queue.split('</ul>')[0], /Practice thing/, 'the drill is not in the real queue');
  assert.match(html, /PRACTICE DRILLS[\s\S]*Practice thing/);
});

test('the low-priority batch button does not claim they are fine', async () => {
  const v = await load();
  const low = Array.from({ length: 3 }, (_, i) => ({ id: `n${i}`, kind: 'real', severity: 'info', title: `n${i}`, districtId: 'gatehouse' }));
  const html = v.renderDeck({ title: 'T', rank: { name: 'R' }, lastSweep: null, items: [], low, lowOpen: true });
  assert.doesNotMatch(html, /ALL FINE/);
  assert.match(html, /NOTHING TO DO HERE/);
});

test('the plain list shows engine timestamps in words too', () => {
  const { groupFindingsBySeverity } = require('../renderer/app.js');
  const { groups } = groupFindingsBySeverity({ modules: [mod('security_baseline_diff', 'security', [{
    title: '7 new listening port(s) since 2026-10-10T18:44:55+00:00', description: 'Taken 2026-10-10T18:44:55+00:00.', severity: 'warning', data: {} }])] });
  assert.strictEqual(groups.warning[0].title, '7 new listening port(s) since 10 October 2026, 18:44 UTC');
  assert.strictEqual(groups.warning[0].description, 'Taken 10 October 2026, 18:44 UTC.');
});

test('clues read dates with the city’s own month names, not a copy', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'renderer', 'game', 'clues.js'), 'utf8');
  assert.match(src, /import \{[^}]*\bMONTHS\b[^}]*\} from '\.\/findings-to-city\.js'/);
  assert.doesNotMatch(src, /const MONTHS =/);
});
