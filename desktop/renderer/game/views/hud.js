import { esc } from '../escape.js';
import { countReclaimed } from '../progress.js';

// With `counts` the HUD shows the two kinds of progress apart: what the computer
// confirmed and what the person reported. Without it, Plan A's RECLAIMED.
export function renderHud({ title, city, progress, counts }) {
  const t = (city && city.totals) || { critical: 0, warning: 0, fog: 0 };
  // Findings, like every other count (district badges, each row's N FOUND).
  const open = (t.critical || 0) + (t.warning || 0);
  const done = countReclaimed(progress);
  return `
  <header class="hud">
    <span class="hud-title">${esc(title)}</span>
    <span class="stat mag"><b>${t.critical}</b> <small>CRITICAL</small></span>
    <span class="stat amb"><b>${t.warning}</b> <small>WARNING</small></span>
    ${t.marked ? `<span class="stat grey"><b>${t.marked}</b> <small>MARKED</small></span>` : ''}
    ${counts
      ? `<span class="stat lime"><b>${Number(counts.confirmed) || 0}</b> <small>CONFIRMED</small></span>
    <span class="stat cyan"><b>${Number(counts.reported) || 0}</b> <small>YOU REPORTED</small></span>`
      : `<span class="stat lime"><b>${done}</b> <small>RECLAIMED</small></span>`}
    ${open ? `<span class="stat grey"><b>${open}</b> <small>TO DO</small></span>` : ''}
    ${t.fog ? `<span class="stat grey"><b>${t.fog}</b> <small>COULDN’T CHECK</small></span>` : ''}
    <span class="switch"><button type="button" data-go="training">TRAINING</button><button type="button" data-act="list">LIST</button><b class="on">CITY</b></span>
  </header>`;
}
