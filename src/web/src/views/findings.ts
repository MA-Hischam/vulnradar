import { api } from '../api';
import { $, bindStatusSelects, findingsTable, html, mount } from '../ui';

export async function renderFindings(el: HTMLElement): Promise<void> {
  const params = new URLSearchParams(location.hash.split('?')[1] ?? '');
  const status = params.get('status') ?? 'active';
  const priority = params.get('priority') ?? '';
  const rows = await api.findings({ status: status === 'all' ? undefined : status, priority });

  mount(el, html`<div class="page">
    <header class="page-head"><h1>Findings</h1></header>
    <form class="filters" aria-label="Filter findings">
      <label>Status
        <select name="status">
          ${[['active', 'Open and in progress'], ['open', 'Open'], ['in_progress', 'In progress'], ['fixed', 'Fixed'],
             ['accepted', 'Risk accepted'], ['all', 'All']].map(([v, l]) =>
            html`<option value="${v}" ${v === status ? html`selected` : ''}>${l}</option>`)}
        </select></label>
      <label>Priority
        <select name="priority">
          ${[['', 'Any'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([v, l]) =>
            html`<option value="${v}" ${v === priority ? html`selected` : ''}>${l}</option>`)}
        </select></label>
      <p class="muted count">${rows.length >= 500 ? 'Showing the first 500 findings' : `${rows.length} ${rows.length === 1 ? 'finding' : 'findings'}`}</p>
    </form>
    ${rows.length ? findingsTable(rows) : html`<p class="empty">No findings match these filters.</p>`}
    <p class="note">Risk = CVSS score × 7 + asset criticality × 6. Vulnerabilities that CISA lists as actively exploited are always critical.</p>
  </div>`);

  const form = $<HTMLFormElement>('.filters', el);
  form.addEventListener('change', () => {
    const q = new URLSearchParams(Object.entries(Object.fromEntries(new FormData(form)) as Record<string, string>).filter(([, v]) => v));
    location.hash = `#/findings?${q}`;
  });
  bindStatusSelects(el, api.setStatus);
}
