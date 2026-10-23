import { HELD_MODULES } from '../held.js';
import { esc } from '../escape.js';
import { skyline, districtLine } from './map.js';
import { reclaimedIn, goneIn } from '../progress.js';
import { checkWords } from '../findings-to-city.js';

const STATUS_BADGE = {
  open: '', later: '<span class="badge skip">LATER</span>',
  yours: '<span class="badge yours">YOURS</span>', reclaimed: '<span class="badge safe">RECLAIMED</span>',
};
const SEV_LABEL = { critical: ['crit', 'CRITICAL'], warning: ['warn', 'WARNING'], info: ['skip', 'NOTE'] };
// How many findings a row stands for, when it's more than one (badges count findings too).
export const foundBadge = (n) => (n > 1 ? `<span class="badge skip">${n} FOUND</span>` : '');

export function renderDistrict({ district: d, progress, scout }) {
  const status = (id) => (progress.missions[id] && progress.missions[id].status) || 'open';
  const missions = d.missions.map((m) => {
    const [cls, label] = SEV_LABEL[m.severity] || SEV_LABEL.warning;
    return `
      <li><button type="button" class="mission-row" data-go="mission:${esc(m.id)}">
        <span class="badge ${cls}">${label}</span>
        <span class="mission-text">${esc(m.title)}</span>
        ${foundBadge((m.findings || []).length)}
        ${STATUS_BADGE[status(m.id)] || ''}
      </button></li>`;
  }).join('');
  // Missions no longer in the scan come from progress. There is nothing to
  // open, so each is a row, not a button. Lit and RECLAIMED only when a
  // re-check confirmed it; otherwise NO LONGER SEEN, neutral.
  const present = new Set(d.missions.map((m) => m.id));
  const reclaimed = reclaimedIn(progress, d).filter((r) => !present.has(r.id)).map((r) => `
      <li><div class="mission-row lit">
        <span class="badge safe">RECLAIMED</span>
        <span class="mission-text">${esc(r.title)}</span>
      </div></li>`).join('');
  const gone = goneIn(progress, d).map((r) => `
      <li><div class="mission-row gone">
        <span class="badge skip">NO LONGER SEEN</span>
        <span class="mission-text">${esc(r.title)}</span>
      </div></li>`).join('');
  const rows = missions + reclaimed + gone;
  const notes = d.notes.map((n) => `<li>${esc(n.title)}</li>`).join('');
  // A monitoring check is never named on the city (held.js): just "A check".
  const fog = d.fog.map((x) => `<li><strong>${esc(HELD_MODULES.has(x.module) ? 'A check' : checkWords(x.module))}</strong>: ${esc(x.reason)}</li>`).join('');
  return `
  <section class="district-screen">
    <div class="crumbs"><button type="button" data-go="map">Your computer</button> / <b>${esc(d.name)}</b></div>
    <h2 class="m-title">${esc(d.name)}</h2>
    ${skyline(d.status)}
    <p class="intel">${esc(districtLine(d, reclaimedIn(progress, d).length))}</p>
    ${rows ? `<div class="panel active"><div class="label">MISSIONS</div><ul class="missions">${rows}</ul>
      ${gone ? '<p class="intel">No longer seen: the latest checkup didn’t report it. Nothing checked it again on its own, so it isn’t counted as fixed.</p>' : ''}</div>` : ''}
    ${fog ? `<div class="panel fogged"><div class="label">COULDN’T CHECK HERE</div><p class="intel">That doesn’t mean it’s safe.</p><ul class="fog-list">${fog}</ul></div>` : ''}
    ${notes ? `<details class="panel"><summary class="label">NOTES (${d.notes.length})</summary><ul class="notes">${notes}</ul></details>` : ''}
    <div class="scout-row">${scout('happy', 54)}<p class="say">${esc(d.missions.length ? 'Pick one. You can stop after any of them.' : 'Nothing to do here right now.')}</p></div>
  </section>`;
}
