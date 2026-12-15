import { api, ApiError } from '../api';
import { bindStatusSelects, findingsTable, formatDate, html, kevTag, mount } from '../ui';

function range(a: { version_exact: string | null; start_incl: string | null; start_excl: string | null; end_incl: string | null; end_excl: string | null }): string {
  if (a.version_exact) return a.version_exact;
  const parts: string[] = [];
  if (a.start_incl) parts.push(`from ${a.start_incl}`);
  if (a.start_excl) parts.push(`after ${a.start_excl}`);
  if (a.end_incl) parts.push(`up to and including ${a.end_incl}`);
  if (a.end_excl) parts.push(`before ${a.end_excl}`);
  return parts.length ? parts.join(', ') : 'all versions';
}

export async function renderCve(el: HTMLElement, [cveId]: string[]): Promise<void> {
  const id = cveId.toUpperCase();
  let cve;
  try {
    cve = await api.cve(id);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      mount(el, html`<div class="page"><h1 class="mono">${id}</h1><p>This vulnerability is not in the local database.</p></div>`);
      return;
    }
    throw err;
  }
  const findings = await api.findings({ cveId: id });

  mount(el, html`<div class="page cve">
    <p class="crumb"><a href="#/findings">Findings</a></p>
    <header class="page-head"><div>
      <h1 class="mono">${cve.cve_id}</h1>
      <p class="facts">
        <span class="score">${cve.cvss_score ?? '–'}<small>CVSS ${cve.cvss_version ?? ''}</small></span>
        ${cve.severity ? html`<span class="tag">${cve.severity.toLowerCase()}</span>` : ''}
        ${kevTag(cve)}
        <span class="muted">Published ${formatDate(cve.published)}</span>
      </p>
    </div></header>

    <p class="description">${cve.description}</p>

    <section>
      <div class="section-head"><h2>Where it affects you</h2></div>
      ${findings.length ? findingsTable(findings) : html`<p class="muted">None of your software is affected.</p>`}
    </section>

    <section class="two-col">
      <div>
        <h2>Affected versions</h2>
        <ul class="plain">${cve.affected.slice(0, 30).map((a) =>
          html`<li><span class="mono">${a.vendor} / ${a.product}</span> <span class="muted">${range(a)}</span></li>`)}</ul>
        ${cve.affected.length > 30 ? html`<p class="muted small">and ${cve.affected.length - 30} more</p>` : ''}
      </div>
      <div>
        <h2>References</h2>
        <ul class="plain refs">${cve.references.filter((r) => /^https?:\/\//.test(r)).map((r) => html`<li><a href="${r}" target="_blank" rel="noopener noreferrer">${r.replace(/^https?:\/\//, '')}</a></li>`)}</ul>
        <p class="small"><a href="https://nvd.nist.gov/vuln/detail/${cve.cve_id}" target="_blank" rel="noopener noreferrer">Full record at NIST NVD</a></p>
      </div>
    </section>
  </div>`);
  bindStatusSelects(el, api.setStatus, () => renderCve(el, [cveId]));
}
