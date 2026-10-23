// Mission progress for game mode, finished lessons, and the command center's
// deck. The scan is the source of truth: progress only remembers what the
// person chose ("later"), what changed between scans, which lessons they
// finished, and the deck (points, rank, drill stats, game tags and sweep
// history). A finding gone from a later scan where its check ran is stored as
// "reclaimed" (the status older builds know), with `confirmed`: true only when
// a re-check of its own check proved it, false after a full scan. Unconfirmed
// reads as "no longer seen": neutral, no points. One whose check errored or
// couldn't run is left as it was: unknown. An older stored "reclaimed" with no
// `confirmed` counts only with a deck.confirmed entry, and otherwise reads as
// "no longer seen"; the record itself is never rewritten for that. No new
// status is ever stored: an older build's migrate() drops all progress on one. Lessons never count
// toward fixes, and nothing in the deck changes anything on the computer.
//
// The key keeps its v1 name so a saved Plan A store is found and migrated.
// monitoringSeen is never stored here: app.js keeps it in memory only.
import { HELD_MODULES } from './held.js';

export const STORE_KEY = 'device-rescue.game.v1';
const STATUSES = new Set(['open', 'later', 'yours', 'reclaimed']);
// Game tags: sorting only.
export const TAGS = new Set(['mine', 'threat', 'closer', 'noted']);
// A sweep is a date and counts. Nothing else: no names, no paths.
export const SWEEP_FIELDS = ['checks', 'critical', 'warning', 'info', 'fog', 'checked', 'secured'];

export function emptyDeck() {
  return { points: 0, rank: 0, drills: { right: 0, tried: 0 }, tags: {}, confirmed: {}, once: {}, sweep: { at: null, keys: {} }, sweeps: [] };
}

export function emptyProgress() {
  return { version: 3, missions: {}, lessons: {}, deck: emptyDeck() };
}

function plainObject(x) {
  return !!x && typeof x === 'object' && !Array.isArray(x);
}

const count = (n) => Number.isInteger(n) && n >= 0;

function validMissions(m) {
  return plainObject(m) && Object.values(m).every((r) => r && STATUSES.has(r.status));
}

function validLessons(l) {
  return plainObject(l) && Object.values(l).every((r) => r && typeof r.completedAt === 'string');
}

export function validSweep(w) {
  return plainObject(w) && typeof w.at === 'string' && SWEEP_FIELDS.every((k) => count(w[k]))
    && Object.keys(w).every((k) => k === 'at' || SWEEP_FIELDS.includes(k));
}

// A stored sweep needs its date and every count; anything else on it is dropped by cleanDeck.
const sweepFieldsOk = (w) => plainObject(w) && typeof w.at === 'string' && SWEEP_FIELDS.every((k) => count(w[k]));

export function validDeck(d) {
  return plainObject(d) && count(d.points) && count(d.rank)
    && plainObject(d.drills) && count(d.drills.right) && count(d.drills.tried)
    && plainObject(d.tags) && Object.values(d.tags).every((t) => plainObject(t) && TAGS.has(t.tag) && typeof t.at === 'string' && typeof t.fp === 'string')
    && plainObject(d.confirmed) && Object.values(d.confirmed).every((v) => typeof v === 'string')
    && plainObject(d.once) && Object.values(d.once).every((v) => v === true)
    && plainObject(d.sweep) && (d.sweep.at === null || typeof d.sweep.at === 'string') && plainObject(d.sweep.keys)
    && (d.sweep.carry === undefined || typeof d.sweep.carry === 'boolean')
    && Array.isArray(d.sweeps) && d.sweeps.every(sweepFieldsOk);
}

// The deck rebuilt from its known fields only, or null when it isn't a valid
// deck. A stray key anywhere (a name, a `monitoringSeen`) is dropped, never
// stored. Object.fromEntries keeps an id like "__proto__" a plain key.
export function cleanDeck(d) {
  if (!validDeck(d)) return null;
  const map = (o, f) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, f(v)]));
  return {
    points: d.points,
    rank: d.rank,
    drills: { right: d.drills.right, tried: d.drills.tried },
    tags: map(d.tags, (t) => ({ tag: t.tag, at: t.at, fp: t.fp })),
    confirmed: map(d.confirmed, (v) => v),
    once: map(d.once, () => true),
    // `carry`: this sweep carries something the game holds (held.js). A bare
    // flag, so the next sweep, even after a restart, isn't paid for its going.
    sweep: { at: d.sweep.at, keys: Object.fromEntries(Object.entries(d.sweep.keys).filter(([, v]) => v === true)),
      ...(d.sweep.carry === true ? { carry: true } : {}) },
    sweeps: d.sweeps.map((w) => Object.fromEntries([['at', w.at], ...SWEEP_FIELDS.map((k) => [k, w[k]])])),
  };
}

// Accepts a stored version 1, 2 or 3 document. Missions are kept whenever they
// are valid; a bad lessons field only costs the lessons, and a bad deck only
// costs the deck.
export function migrate(raw) {
  if (!plainObject(raw) || !validMissions(raw.missions)) return emptyProgress();
  const lessons = validLessons(raw.lessons) ? raw.lessons : {};
  if (raw.version === 1) return { version: 3, missions: raw.missions, lessons: {}, deck: emptyDeck() };
  if (raw.version === 2) return { version: 3, missions: raw.missions, lessons, deck: emptyDeck() };
  if (raw.version === 3) return { version: 3, missions: raw.missions, lessons, deck: cleanDeck(raw.deck) || emptyDeck() };
  return emptyProgress();
}

export function loadProgress(storage) {
  try {
    const raw = storage ? storage.getItem(STORE_KEY) : null;
    if (!raw) return emptyProgress();
    return migrate(JSON.parse(raw));
  } catch (_) {
    return emptyProgress();
  }
}

export function saveProgress(storage, progress) {
  try {
    storage.setItem(STORE_KEY, JSON.stringify(progress));
    return true;
  } catch (_) {
    return false;
  }
}

// Only a module that says it ran (status "ok") counts; no status checked nothing.
export function ranOkModules(doc) {
  const out = new Set();
  for (const m of (doc && Array.isArray(doc.modules) ? doc.modules : [])) {
    if (m && typeof m.name === 'string' && m.status === 'ok' && m.supported !== false) out.add(m.name);
  }
  return out;
}

function allMissions(city) {
  return (city && Array.isArray(city.districts) ? city.districts : []).flatMap((d) => d.missions || []);
}

function base(progress) {
  return {
    version: 3,
    missions: { ...((progress && progress.missions) || {}) },
    lessons: { ...((progress && progress.lessons) || {}) },
    deck: (progress && cleanDeck(progress.deck)) || emptyDeck(),
  };
}

// The deck changes only through the ledger (ledger.js); an invalid one is
// refused, and a valid one is rebuilt from its known fields.
export function setDeck(progress, deck) {
  const next = base(progress);
  const clean = cleanDeck(deck);
  if (clean) next.deck = clean;
  return next;
}

// Records keep a mission's title and id, which can name a program and a path.
// Monitoring software is never recorded: the controller already holds it out
// of the city (held.js), and this skips it again, and drops any older record
// of it, so nothing about it is ever written.
// `rechecked`: the modules a re-check just ran (recheck in controller.js). Only
// their missing findings are confirmed; a full scan's are not (confirmed: false).
export function reconcile(progress, city, ranOk, now, rechecked = null) {
  const next = base(progress);
  for (const [id, rec] of Object.entries(next.missions)) {
    if (HELD_MODULES.has(rec.module)) delete next.missions[id];
  }
  const cameBack = [];
  const present = new Set();
  for (const m of allMissions(city)) {
    if (HELD_MODULES.has(m.module)) continue;
    present.add(m.id);
    const prev = next.missions[m.id];
    let status;
    if (m.marked) status = 'yours';
    else if (!prev || prev.status === 'yours') status = 'open';
    else if (prev.status === 'reclaimed') {
      status = 'open';
      // "Something you fixed came back" only for a fix a re-check confirmed.
      if (isConfirmed(next, m.id, prev)) cameBack.push(m.id);
    } else status = prev.status;
    // districtId and title are kept so a mission that is no longer in the scan
    // can still be shown in its district and on its milestone.
    // Older records without them still load; they are filled in here.
    if (!prev || prev.status !== status || prev.districtId !== m.districtId || prev.title !== m.title) {
      next.missions[m.id] = { status, module: m.module, districtId: m.districtId, title: m.title,
        updatedAt: !prev || prev.status !== status ? now : prev.updatedAt };
    }
  }
  for (const [id, rec] of Object.entries(next.missions)) {
    if (present.has(id) || rec.status === 'reclaimed' || rec.status === 'yours') continue;
    if (!ranOk.has(rec.module)) continue; // couldn't check: unknown, left as it was
    const confirmed = !!(rechecked && rechecked.has(rec.module));
    next.missions[id] = { ...rec, status: 'reclaimed', confirmed, updatedAt: now };
  }
  return { progress: next, cameBack };
}

// Reclaimed means a re-check proved it: the record says so, or the deck holds
// the confirmed fix (ledger.js confirmFix, for records saved before `confirmed`).
export function isConfirmed(progress, id, rec) {
  if (!rec || rec.status !== 'reclaimed') return false;
  if (rec.confirmed === true) return true;
  if (rec.confirmed === false) return false; // a full scan's: deck.confirmed can't override it
  const c = progress && progress.deck && progress.deck.confirmed;
  return !!(c && Object.prototype.hasOwnProperty.call(c, id));
}

// A finding no longer in the scan, with no re-check behind it.
const isGone = (progress, id, rec) => !!rec && rec.status === 'reclaimed' && !isConfirmed(progress, id, rec);

// `about` is { districtId, title } of the mission, when known.
export function setStatus(progress, id, status, module, now, about = {}) {
  if (HELD_MODULES.has(module)) return base(progress); // never recorded (see reconcile)
  const prev = progress.missions[id] || {};
  const next = base(progress);
  next.missions[id] = { ...prev, ...about, status, module, updatedAt: now };
  return next;
}

export function setLessonDone(progress, id, now) {
  const next = base(progress);
  next.lessons[id] = { completedAt: now };
  return next;
}

export function lessonDone(progress, id) {
  return !!(progress && progress.lessons && progress.lessons[id]);
}

function recordsIn(progress, district, keep) {
  const records = (progress && progress.missions) || {};
  const present = new Map((district.missions || []).map((m) => [m.id, m]));
  return Object.entries(records)
    .filter(([id, r]) => keep(id, r) && (present.has(id) || r.districtId === district.id))
    .map(([id, r]) => ({ id, title: (present.get(id) || {}).title || r.title || 'Something that’s gone now' }));
}

// Missions in this district a re-check confirmed gone: the ones still in the
// scan with that status, and the ones the scan no longer reports.
export function reclaimedIn(progress, district) {
  return recordsIn(progress, district, (id, r) => isConfirmed(progress, id, r));
}

// Missions in this district a later scan no longer reports, with no re-check
// behind it: "no longer seen", never reclaimed.
export function goneIn(progress, district) {
  const present = new Set((district.missions || []).map((m) => m.id));
  return recordsIn(progress, district, (id, r) => !present.has(id) && isGone(progress, id, r));
}

export function recheckOutcome(missionId, cityAfter, response) {
  if (!response || response.ok !== true || !response.module) return 'couldnt';
  if (response.module.status === 'error' || response.module.supported === false) return 'couldnt';
  const m = allMissions(cityAfter).find((x) => x.id === missionId);
  if (!m) return 'reclaimed';
  return m.marked ? 'yours' : 'not-yet';
}

export function countReclaimed(progress) {
  return Object.entries((progress && progress.missions) || {}).filter(([id, r]) => isConfirmed(progress, id, r)).length;
}
