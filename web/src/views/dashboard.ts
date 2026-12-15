import { api, type Priority } from '../api';
import { $, bindStatusSelects, errorText, findingsTable, html, mount, PRIORITY_LABEL, toast } from '../ui';

export async function renderDashboard(el: HTMLElement): Promise<void> {
  const d = await api.dashboard();
  const order: Priority[] = ['critical', 'high', 'medium', 'low'];
  const total = order.reduce((n, p) => n + d.by_priority[p], 0);

  const headline = d.assets === 0
    ? 'Start by adding the machines you look after.'
    : d.critical_open > 0
      ? `${d.critical_open} ${d.critical_open === 1 ? 'vulnerability needs' : 'vulnerabilities need'} attention now.`
      : d.open_total > 0 ? 'Nothing critical. Work through the remaining findings when you can.' : 'No open findings.';

  mount(el, html`<div class="page">
    <header class="page-head">
      <h1 class="headline">${headline}</h1>
      <button class="btn" id="refresh" type="button">Check for new matches</button>
    </header>

    ${d.assets === 0 ? html`<section class="empty">
        <p>Add an asset, then list the software installed on it. VulnRadar looks the software up in the NIST
        vulnerability database and in the CISA list of actively exploited vulnerabilities.</p>
        <a class="btn btn-primary" href="#/assets">Add your first asset</a>
      </section>` : html`
      <dl class="figures">
        <div class="fig fig-critical"><dt>Critical, open</dt><dd>${d.critical_open}</dd></div>
        <div class="fig"><dt>Known to be exploited</dt><dd>${d.kev_open}</dd></div>
        <div class="fig"><dt>Open findings</dt><dd>${d.open_total}</dd></div>
        <div class="fig"><dt>Assets / software</dt><dd>${d.assets}<span class="muted"> / ${d.software}</span></dd></div>
        <div class="fig"><dt>Average days to fix</dt><dd>${d.mean_days_to_fix ?? '–'}</dd></div>
      </dl>

      ${total > 0 ? html`<section aria-label="Open findings by priority">
        <div class="mix" role="img" aria-label="${order.map((p) => `${d.by_priority[p]} ${p}`).join(', ')}">
          ${order.filter((p) => d.by_priority[p] > 0).map((p) =>
            html`<a class="mix-${p}" style="flex:${d.by_priority[p]}" href="#/findings?priority=${p}" title="${d.by_priority[p]} ${PRIORITY_LABEL[p].toLowerCase()}"></a>`)}
        </div>
        <ul class="mix-legend">${order.map((p) => html`<li><span class="dot dot-${p}"></span>${PRIORITY_LABEL[p]} ${d.by_priority[p]}</li>`)}</ul>
      </section>` : ''}

      <section>
        <div class="section-head"><h2>Fix these first</h2><a href="#/findings">All findings</a></div>
        ${d.top_findings.length ? findingsTable(d.top_findings) : html`<p class="muted">No open findings. New software is checked automatically.</p>`}
      </section>`}
  </div>`);

  bindStatusSelects(el, api.setStatus, () => renderDashboard(el));
  $('#refresh', el).addEventListener('click', async (e) => {
    const btn = e.currentTarget as HTMLButtonElement;
    btn.disabled = true;
    btn.textContent = 'Checking…';
    try {
      const r = await api.refresh();
      toast(r.pending.length
        ? `Still downloading data for ${r.pending.map((p) => p.product).join(', ')}. Check again in a minute.`
        : `Checked. ${r.matched} matching vulnerabilities.`);
      await renderDashboard(el);
    } catch (err) {
      toast(errorText(err), 'error');
      btn.disabled = false;
      btn.textContent = 'Check for new matches';
    }
  });
}
