// Small rendering helpers: an escaping `html` template tag and shared UI snippets.
import type { Finding, Priority, Status } from './api';

class Raw {
  constructor(public readonly value: string) {}
  toString(): string { return this.value; }
}

const escapeHtml = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

function render(v: unknown): string {
  if (v === null || v === undefined || v === false) return '';
  if (v instanceof Raw) return v.value;
  if (Array.isArray(v)) return v.map(render).join('');
  return escapeHtml(String(v));
}

/** Template tag: interpolated values are escaped unless they come from another html`` call. */
export function html(strings: TemplateStringsArray, ...values: unknown[]): Raw {
  let out = strings[0];
  values.forEach((v, i) => { out += render(v) + strings[i + 1]; });
  return new Raw(out);
}

export const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document): T =>
  root.querySelector(sel) as T;
export const $$ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document): T[] =>
  [...root.querySelectorAll(sel)] as T[];

export function mount(el: HTMLElement, content: Raw): void {
  el.innerHTML = content.value;
}

export const PRIORITY_LABEL: Record<Priority, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
export const STATUS_LABEL: Record<Status, string> = {
  open: 'Open', in_progress: 'In progress', fixed: 'Fixed', accepted: 'Risk accepted',
};

export const priorityTag = (p: Priority) => html`<span class="tag tag-${p}">${PRIORITY_LABEL[p]}</span>`;
export const kevTag = (f: { in_kev: boolean; kev_due: string | null }) =>
  f.in_kev ? html`<span class="tag tag-kev" title="Listed in the CISA catalogue of vulnerabilities that are being exploited">Exploited${f.kev_due ? html` · fix by ${formatDate(f.kev_due)}` : ''}</span>` : '';

export function statusSelect(f: Finding): Raw {
  return html`<select class="status-select" data-finding="${f.id}" aria-label="Status of ${f.cve_id} on ${f.hostname}">
    ${(Object.keys(STATUS_LABEL) as Status[]).map((s) =>
      html`<option value="${s}" ${s === f.status ? html`selected` : ''}>${STATUS_LABEL[s]}</option>`)}
  </select>`;
}

export function formatDate(iso: string | null): string {
  if (!iso) return '–';
  return new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

export function cveLink(id: string): Raw {
  return html`<a class="mono" href="#/cves/${id}">${id}</a>`;
}

let toastTimer: number | undefined;
export function toast(message: string, kind: 'ok' | 'error' = 'ok'): void {
  let el = document.getElementById('toast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'toast';
    el.setAttribute('role', 'status');
    document.body.append(el);
  }
  el.textContent = message;
  el.className = `toast toast-${kind} show`;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el!.classList.remove('show'), 3500);
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : 'Something went wrong';
}

/** Wire up status dropdowns inside `root`; calls onChange after a successful update. */
export function bindStatusSelects(root: ParentNode, setStatus: (id: number, s: Status) => Promise<unknown>, onChange?: () => void): void {
  for (const sel of $$<HTMLSelectElement>('.status-select', root)) {
    sel.addEventListener('change', async () => {
      try {
        await setStatus(Number(sel.dataset.finding), sel.value as Status);
        toast(`Status set to ${STATUS_LABEL[sel.value as Status].toLowerCase()}`);
        onChange?.();
      } catch (err) {
        toast(errorText(err), 'error');
      }
    });
  }
}

/** Table of findings, shared by dashboard, findings and asset pages. */
export function findingsTable(rows: Finding[], opts: { showAsset?: boolean } = {}): Raw {
  const showAsset = opts.showAsset ?? true;
  return html`<div class="table-wrap"><table class="findings">
    <thead><tr>
      <th>Priority</th><th class="num">Risk</th><th>Vulnerability</th><th>Software</th>
      ${showAsset ? html`<th>Asset</th>` : ''}<th>Status</th>
    </tr></thead>
    <tbody>${rows.map((f) => html`<tr>
      <td>${priorityTag(f.priority)}</td>
      <td class="num risk">${f.risk_score}</td>
      <td class="vuln">${cveLink(f.cve_id)} ${kevTag(f)}<p class="summary">${f.summary}</p></td>
      <td><span class="product">${f.product}</span> <span class="mono muted">${f.version}</span></td>
      ${showAsset ? html`<td><a href="#/assets/${f.asset_id}">${f.hostname}</a></td>` : ''}
      <td>${statusSelect(f)}</td>
    </tr>`)}</tbody>
  </table></div>`;
}
