import { api, type AssetType } from '../api';
import { $, errorText, html, mount, toast } from '../ui';

export const TYPE_LABEL: Record<AssetType, string> = {
  server: 'Server', workstation: 'Workstation', network: 'Network device', medical: 'Medical device', other: 'Other',
};
export const CRITICALITY_HELP = '1 = unimportant, 5 = business critical';

export function assetFields(a?: { hostname: string; type: AssetType; criticality: number; location: string }) {
  return html`
    <label>Name or hostname<input name="hostname" required maxlength="120" value="${a?.hostname ?? ''}" placeholder="pc-reception-01" /></label>
    <label>Type<select name="type">${(Object.keys(TYPE_LABEL) as AssetType[]).map((t) =>
      html`<option value="${t}" ${t === (a?.type ?? 'workstation') ? html`selected` : ''}>${TYPE_LABEL[t]}</option>`)}</select></label>
    <label>Criticality<select name="criticality" title="${CRITICALITY_HELP}">${[1, 2, 3, 4, 5].map((n) =>
      html`<option value="${n}" ${n === (a?.criticality ?? 3) ? html`selected` : ''}>${n}</option>`)}</select></label>
    <label>Location<input name="location" maxlength="120" value="${a?.location ?? ''}" placeholder="Ward 3, room 12" /></label>`;
}

export async function renderAssets(el: HTMLElement): Promise<void> {
  const assets = await api.assets();

  mount(el, html`<div class="page">
    <header class="page-head"><h1>Assets</h1></header>
    <details class="add-panel" ${assets.length === 0 ? html`open` : ''}>
      <summary class="btn btn-primary">Add asset</summary>
      <form class="inline-form" id="add-asset">
        ${assetFields()}
        <button class="btn btn-primary" type="submit">Save asset</button>
      </form>
      <p class="muted small">Criticality: ${CRITICALITY_HELP}. It raises the risk score of every finding on this asset.</p>
    </details>

    ${assets.length ? html`<div class="table-wrap"><table>
      <thead><tr><th>Asset</th><th>Type</th><th class="num">Criticality</th><th class="num">Software</th><th class="num">Open findings</th><th class="num">Highest risk</th></tr></thead>
      <tbody>${assets.map((a) => html`<tr>
        <td><a href="#/assets/${a.id}">${a.hostname}</a>${a.location ? html`<div class="muted small">${a.location}</div>` : ''}</td>
        <td>${TYPE_LABEL[a.type]}</td>
        <td class="num">${a.criticality}</td>
        <td class="num">${a.software_count}</td>
        <td class="num">${a.open_findings}</td>
        <td class="num risk">${a.max_risk ?? '–'}</td>
      </tr>`)}</tbody></table></div>`
    : html`<p class="empty">No assets yet. Add the machines you are responsible for, one by one.</p>`}
  </div>`);

  const form = $<HTMLFormElement>('#add-asset', el);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!form.reportValidity()) return;
    const data = Object.fromEntries(new FormData(form)) as Record<string, string>;
    try {
      const a = await api.createAsset({ ...data, criticality: Number(data.criticality) } as never);
      toast(`Asset ${a.hostname} saved`);
      location.hash = `#/assets/${a.id}`;
    } catch (err) {
      toast(errorText(err), 'error');
    }
  });
}
