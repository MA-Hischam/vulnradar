import { api, type ProductSuggestion } from '../api';
import { $, $$, bindStatusSelects, errorText, findingsTable, html, mount, toast } from '../ui';
import { assetFields, TYPE_LABEL } from './assets';

export async function renderAssetDetail(el: HTMLElement, [idParam]: string[]): Promise<void> {
  const id = Number(idParam);
  const [asset, findings] = await Promise.all([api.asset(id), api.findings({ assetId: id, status: 'active', limit: 50 })]);

  mount(el, html`<div class="page">
    <p class="crumb"><a href="#/assets">Assets</a></p>
    <header class="page-head">
      <div>
        <h1>${asset.hostname}</h1>
        <p class="muted">${TYPE_LABEL[asset.type]} · criticality ${asset.criticality}${asset.location ? html` · ${asset.location}` : ''}</p>
      </div>
      <div class="actions">
        <button class="btn" id="edit" type="button">Edit</button>
        <button class="btn btn-danger" id="delete" type="button">Delete asset</button>
      </div>
    </header>
    <form class="inline-form" id="edit-form" hidden>
      ${assetFields(asset)}
      <button class="btn btn-primary" type="submit">Save changes</button>
    </form>

    <section>
      <div class="section-head"><h2>Installed software</h2></div>
      ${asset.software.length ? html`<div class="table-wrap"><table>
        <thead><tr><th>Product</th><th>Vendor</th><th>Version</th><th class="num">Open findings</th><th></th></tr></thead>
        <tbody>${asset.software.map((s) => html`<tr>
          <td class="product">${s.product}</td>
          <td class="muted">${s.vendor}</td>
          <td><form class="version-form" data-software="${s.id}">
            <input class="mono" name="version" value="${s.version}" aria-label="Installed version of ${s.product}" required />
            <button class="btn btn-small" type="submit">Update</button></form></td>
          <td class="num">${s.open_findings}</td>
          <td class="num"><button class="link danger" data-remove="${s.id}" type="button">Remove</button></td>
        </tr>`)}</tbody></table></div>` : html`<p class="muted">No software listed yet.</p>`}

      <form class="add-software" id="add-software" autocomplete="off">
        <h3>Add software</h3>
        <p class="muted small">Search the NIST product list so the names match its vulnerability records, then enter the installed version.</p>
        <div class="search-row">
          <label class="grow">Search product<input id="q" placeholder="e.g. 7-zip, chrome, firefox" minlength="2" /></label>
          <button class="btn" id="search" type="button">Search</button>
        </div>
        <ul class="suggestions" id="suggestions"></ul>
        <div class="search-row">
          <label>Vendor<input name="vendor" required class="mono" /></label>
          <label>Product<input name="product" required class="mono" /></label>
          <label>Version<input name="version" required class="mono" placeholder="22.01" /></label>
          <button class="btn btn-primary" type="submit">Add software</button>
        </div>
      </form>
    </section>

    <section>
      <div class="section-head"><h2>Open findings on this asset</h2>${findings.length >= 50 ? html`<span class="muted small">Showing the 50 most urgent</span>` : ''}</div>
      ${findings.length ? findingsTable(findings, { showAsset: false }) : html`<p class="muted">None right now.</p>`}
    </section>
  </div>`);

  const reload = () => renderAssetDetail(el, [idParam]);
  bindStatusSelects(el, api.setStatus, reload);

  const editForm = $<HTMLFormElement>('#edit-form', el);
  $('#edit', el).addEventListener('click', () => { editForm.hidden = !editForm.hidden; });
  editForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(editForm)) as Record<string, string>;
    try {
      await api.updateAsset(id, { ...data, criticality: Number(data.criticality) } as never);
      toast('Changes saved. Risk scores are recalculated in the background.');
      await reload();
    } catch (err) { toast(errorText(err), 'error'); }
  });

  $('#delete', el).addEventListener('click', async () => {
    if (!confirm(`Delete ${asset.hostname} with all its software and findings?`)) return;
    try {
      await api.deleteAsset(id);
      toast(`Deleted ${asset.hostname}`);
      location.hash = '#/assets';
    } catch (err) { toast(errorText(err), 'error'); }
  });

  for (const f of $$<HTMLFormElement>('.version-form', el)) {
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api.updateSoftware(Number(f.dataset.software), new FormData(f).get('version') as string);
        toast('Version updated. Findings are being re-checked.');
        setTimeout(reload, 1500);
      } catch (err) { toast(errorText(err), 'error'); }
    });
  }
  for (const b of $$<HTMLButtonElement>('[data-remove]', el)) {
    b.addEventListener('click', async () => {
      try {
        await api.deleteSoftware(Number(b.dataset.remove));
        await reload();
      } catch (err) { toast(errorText(err), 'error'); }
    });
  }

  // product search via the NVD CPE dictionary
  const addForm = $<HTMLFormElement>('#add-software', el);
  const list = $('#suggestions', el);
  const q = $<HTMLInputElement>('#q', el);
  const search = async () => {
    if (q.value.trim().length < 2) return;
    list.innerHTML = '<li class="muted">Searching…</li>';
    try {
      const results = await api.suggest(q.value.trim());
      mount(list, results.length ? html`${results.map((r: ProductSuggestion) => html`<li><button type="button" class="suggestion"
          data-vendor="${r.vendor}" data-product="${r.product}"><span class="mono">${r.vendor} / ${r.product}</span>
          <span class="muted">${r.example}</span></button></li>`)}`
        : html`<li class="muted">Nothing found. Try a shorter or different name.</li>`);
      for (const b of $$<HTMLButtonElement>('.suggestion', list)) {
        b.addEventListener('click', () => {
          (addForm.elements.namedItem('vendor') as HTMLInputElement).value = b.dataset.vendor!;
          (addForm.elements.namedItem('product') as HTMLInputElement).value = b.dataset.product!;
          list.innerHTML = '';
          (addForm.elements.namedItem('version') as HTMLInputElement).focus();
        });
      }
    } catch (err) {
      mount(list, html`<li class="error">${errorText(err)}</li>`);
    }
  };
  $('#search', el).addEventListener('click', search);
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); search(); } });

  addForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!addForm.reportValidity()) return;
    const data = Object.fromEntries(new FormData(addForm)) as Record<string, string>;
    try {
      await api.addSoftware(id, { vendor: data.vendor, product: data.product, version: data.version });
      toast(`${data.product} added. Vulnerability data for new products can take a minute to arrive.`);
      setTimeout(reload, 1500);
    } catch (err) { toast(errorText(err), 'error'); }
  });
}
