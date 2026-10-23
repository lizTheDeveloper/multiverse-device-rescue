// Turns an engine scan (rescue scan --json) into a city: one district per
// kind of problem, one mission per warning or critical finding, notes for info
// findings, and fog where a check couldn't run. Pure; no DOM.

export const DISTRICTS = [
  { id: 'gatehouse', category: 'security', name: 'The Gatehouse', blurb: 'Security: things that start on their own, permissions, protection.' },
  { id: 'wires', category: 'network', name: 'The Wires', blurb: 'Network: your Wi-Fi, router and connections.' },
  { id: 'foundations', category: 'integrity', name: 'The Foundations', blurb: 'Integrity: updates, disk health, system files.' },
  { id: 'engine-room', category: 'performance', name: 'The Engine Room', blurb: 'Performance: speed, memory and storage.' },
  { id: 'junkyard', category: 'bloatware', name: 'The Junkyard', blurb: 'Clutter: preinstalled extras and leftovers.' },
];
export const OUTSKIRTS = { id: 'outskirts', category: null, name: 'The Outskirts', blurb: 'Everything else the checkup noticed.' };
const SEVERITY_RANK = { critical: 2, warning: 1, info: 0 };
const OPEN_SEVERITY = new Set(['critical', 'warning']);
// Data fields that name the thing a finding is about, most specific first.
const STABLE_KEYS = ['plist', 'path', 'program', 'label', 'bundle_id', 'extension_id', 'name', 'target', 'id'];

function districtFor(category) {
  return DISTRICTS.find((d) => d.category === category) || OUTSKIRTS;
}

export function districtIdFor(category) {
  return districtFor(category).id;
}

// Not the mark id (markable.id / data.known_item_id): rescue/known_items.py
// hashes the program's content into it, so it changes when the program does.
// The engine keeps code and data.plist on a marked finding, so this identity
// holds across mark, unmark and a changed program.
export function findingIdentity(finding) {
  const fd = finding || {};
  const data = fd.data && typeof fd.data === 'object' ? fd.data : {};
  const what = fd.code || fd.title || '';
  for (const key of STABLE_KEYS) {
    if (typeof data[key] === 'string' && data[key] !== '') return `${fd.module}|${what}|${key}=${data[key]}`;
  }
  return `${fd.module}|${what}`;
}

export function missionSteps(finding) {
  const rem = finding && finding.remediation;
  if (rem && Array.isArray(rem.steps) && rem.steps.length) return rem.steps;
  const text = String((finding && finding.description) || '');
  const m = text.split(/what to do:?/i);
  if (m.length > 1) {
    const lines = m.slice(1).join(' ').split('\n').map((l) => l.trim())
      .filter(Boolean).map((l) => l.replace(/^(\d+[.)]|[-*•])\s*/, ''));
    if (lines.length) return lines.map((title, i) => ({ number: i + 1, title, body: '' }));
  }
  return [{ number: 1, title: text.trim() || 'Follow the steps in the list view.', body: '' }];
}

// Engine bookkeeping on a finding, never what tells two findings apart.
const NOT_DETAIL = new Set(['known_item_id', 'marked_by_user', 'marked_at', 'marked_kind', 'original_severity', 'original_title',
  'mark_stale', 'user_mark_ignored']);
const DETAIL_KEYS = 4;
// Bookkeeping that differs between any two findings: shown last, if at all.
const DETAIL_LAST = ['confidence', 'pid'];
const DETAIL_MAX = 120;
const scalar = (v) => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean');
function detailValue(v) {
  if (scalar(v)) return String(v);
  if (Array.isArray(v) && v.length && v.every(scalar)) return v.map(String).join(', ');
  return null;
}
const clip = (s) => (s.length > DETAIL_MAX ? `${s.slice(0, DETAIL_MAX - 1)}…` : s);

// What sets each of a mission's findings apart: the evidence fields whose
// values differ between them (each destination, each extension, each port).
// One finding alone needs none. Fields they share say nothing new.
export function findingItems(findings) {
  const list = (Array.isArray(findings) ? findings : []).filter((x) => x && typeof x === 'object');
  const dataOf = (x) => (x.data && typeof x.data === 'object' ? x.data : {});
  const keys = [];
  if (list.length > 1) {
    for (const x of list) {
      for (const k of Object.keys(dataOf(x))) {
        if (NOT_DETAIL.has(k) || keys.includes(k)) continue;
        const vals = list.map((y) => detailValue(dataOf(y)[k]));
        if (vals.some((val) => val !== null) && new Set(vals).size > 1) keys.push(k);
      }
    }
  }
  keys.sort((a, b) => DETAIL_LAST.indexOf(a) - DETAIL_LAST.indexOf(b));
  return list.map((x) => {
    const parts = keys.slice(0, DETAIL_KEYS).map((k) => [k, detailValue(dataOf(x)[k])]).filter(([, val]) => val !== null && val !== '')
      .map(([k, val]) => `${k.replace(/_/g, ' ')}: ${clip(val)}`);
    return { title: x.title || 'Something worth a look', detail: plainTimestamps(parts.join(' · ')), severity: x.severity };
  });
}

export const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const ISO_TIME = /\b(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?/g;
// A timestamp in an engine's title or description, in words: the date and
// time as written ("10 October 2026, 18:44 UTC"), never shifted to another zone.
export function plainTimestamps(text) {
  if (typeof text !== 'string') return text;
  return text.replace(ISO_TIME, (all, y, mo, d, h, mi, zone) => {
    const month = MONTHS[Number(mo) - 1];
    if (!month) return all;
    const utc = zone === 'Z' || /^[+-]00:?00$/.test(zone || '');
    return `${Number(d)} ${month} ${y}, ${h}:${mi}${utc ? ' UTC' : ''}`;
  });
}

// A finding the person marked as theirs (rescue/known_items.py): the engine
// lowers it to info and keeps the old severity. It is counted as marked, never
// as critical or warning. A mark with no valid old severity is never promoted.
export function isMarked(finding) {
  return !!(finding && finding.data && finding.data.marked_by_user === true);
}

// Counts of findings, the same unit everywhere a number is shown: the HUD,
// district badges and each mission row's "N FOUND". A marked finding counts as
// marked only.
export function countFindings(missions) {
  const out = { critical: 0, warning: 0, marked: 0 };
  for (const m of missions || []) {
    for (const x of m.findings || []) {
      if (isMarked(x)) out.marked += 1;
      else if (OPEN_SEVERITY.has(x.severity)) out[x.severity] += 1;
    }
  }
  return out;
}

function emptyDistrict(d) {
  return { id: d.id, name: d.name, blurb: d.blurb, category: d.category, missions: [], notes: [], fog: [], checksRan: 0, status: 'none' };
}

function statusOf(d) {
  // Marked-as-mine missions are counted as MARKED, never as something open.
  const open = d.missions.filter((m) => !m.marked && OPEN_SEVERITY.has(m.severity));
  if (open.length) return open.some((m) => m.severity === 'critical') ? 'hot' : 'warn';
  if (d.fog.length && d.checksRan === 0) return 'fog';
  if (d.fog.length) return 'partial';
  return d.checksRan > 0 || d.notes.length || d.missions.length ? 'clear' : 'none';
}

export function findingsToCity(doc) {
  const byId = new Map([...DISTRICTS, OUTSKIRTS].map((d) => [d.id, emptyDistrict(d)]));
  const missions = new Map();
  const totals = { critical: 0, warning: 0, info: 0, fog: 0, marked: 0 };
  const modules = doc && Array.isArray(doc.modules) ? doc.modules : [];

  for (const mod of modules) {
    if (!mod || typeof mod.name !== 'string') continue;
    const district = byId.get(districtFor(mod.category).id);
    if (mod.status === 'error' || mod.supported === false) {
      district.fog.push({ module: mod.name, reason: mod.unsupported_reason || mod.error || 'This check couldn’t run.' });
      totals.fog += 1;
    } else {
      district.checksRan += 1;
    }
    for (const raw of Array.isArray(mod.findings) ? mod.findings : []) {
      if (!raw || typeof raw !== 'object') continue;
      // Titles and descriptions as the person reads them: no raw timestamps.
      const finding = { ...raw, module: mod.name };
      if (typeof finding.title === 'string') finding.title = plainTimestamps(finding.title);
      if (typeof finding.description === 'string') finding.description = plainTimestamps(finding.description);
      // A finding the person marked as theirs comes back as info (known_items.py),
      // with its old severity kept. It stays a mission, shown as "yours", and is
      // counted as marked. Without a valid old severity it stays at info.
      const markedByUser = isMarked(finding);
      const original = markedByUser && finding.data.original_severity;
      const sev = markedByUser
        ? (OPEN_SEVERITY.has(original) ? original : 'info')
        : (OPEN_SEVERITY.has(finding.severity) ? finding.severity : 'info');
      if (markedByUser) totals.marked += 1; else totals[sev] += 1;
      // A marked finding is a mission even at info, so it never vanishes from
      // the city (and is never taken for gone).
      if (sev === 'info' && !markedByUser) { district.notes.push(finding); continue; }
      const id = findingIdentity({ ...raw, module: mod.name }); // as the engine wrote it, so it never shifts
      const existing = missions.get(id);
      if (existing) {
        existing.findings.push(finding);
        if (SEVERITY_RANK[sev] > SEVERITY_RANK[existing.severity]) { existing.severity = sev; existing.primary = finding; }
        existing.fixable = existing.fixable || !!finding.fixable;
        existing.markable = existing.markable || !!finding.markable;
        existing.marked = existing.marked && !!(finding.data && finding.data.marked_by_user === true);
        continue;
      }
      const mission = {
        id, module: mod.name, code: finding.code || null, severity: sev, districtId: district.id,
        title: finding.title || 'Something worth a look',
        description: finding.description || '',
        steps: missionSteps(finding),
        walkthroughTitle: (finding.remediation && finding.remediation.title) || null,
        safetyNote: (finding.remediation && finding.remediation.safety_note) || null,
        findings: [finding], primary: finding,
        fixable: !!finding.fixable, markable: !!finding.markable,
        marked: !!(finding.data && finding.data.marked_by_user === true),
      };
      missions.set(id, mission);
      district.missions.push(mission);
    }
  }

  for (const m of missions.values()) {
    m.title = m.primary.title || m.title;
    m.description = m.primary.description || m.description;
    m.steps = missionSteps(m.primary);
    m.items = findingItems(m.findings);
    // A title that names one of several different things says there are more.
    const others = m.findings.length - 1;
    if (others > 0 && new Set(m.findings.map((x) => x.title)).size > 1) m.title = `${m.title} (and ${others} more)`;
  }
  const districts = [...byId.values()]
    .filter((d) => d.id !== 'outskirts' || d.missions.length || d.notes.length || d.fog.length)
    .map((d) => {
      d.missions.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
      return { ...d, status: statusOf(d) };
    });
  return { districts, totals };
}

// A check's name in words, never its module id: "launch_agents_audit" →
// "Launch agents audit".
export function checkWords(name) {
  const w = String(name == null ? '' : name).replace(/[_-]+/g, ' ').trim();
  return w ? w[0].toUpperCase() + w.slice(1) : 'A check';
}
