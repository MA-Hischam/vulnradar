// Entry point: hash router + app shell. Each view renders into the main area.
import './styles.css';
import { api, auth, type Me } from './api';
import { $, errorText, html, mount } from './ui';
import { renderLogin } from './views/login';
import { renderDashboard } from './views/dashboard';
import { renderAssets } from './views/assets';
import { renderAssetDetail } from './views/assetDetail';
import { renderFindings } from './views/findings';
import { renderCve } from './views/cve';

type View = (el: HTMLElement, params: string[]) => Promise<void>;

const routes: { pattern: RegExp; view: View; nav?: string; title: string }[] = [
  { pattern: /^\/dashboard$/, view: renderDashboard, nav: 'dashboard', title: 'Overview' },
  { pattern: /^\/assets$/, view: renderAssets, nav: 'assets', title: 'Assets' },
  { pattern: /^\/assets\/(\d+)$/, view: renderAssetDetail, nav: 'assets', title: 'Asset' },
  { pattern: /^\/findings$/, view: renderFindings, nav: 'findings', title: 'Findings' },
  { pattern: /^\/cves\/(CVE-\d{4}-\d+)$/i, view: renderCve, nav: 'findings', title: 'Vulnerability' },
];

const app = document.getElementById('app')!;
let me: Me | null = null;

function renderShell(): void {
  mount(app, html`
    <a class="skip" href="#main">Skip to content</a>
    <aside class="sidebar">
      <a class="brand" href="#/dashboard" aria-label="VulnRadar overview">
        <svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" /><circle cx="16" cy="16" r="6" /><circle class="blip" cx="23.5" cy="8.5" r="2.6" /></svg>
        <span>VulnRadar</span>
      </a>
      <nav aria-label="Main">
        <a data-nav="dashboard" href="#/dashboard">Overview</a>
        <a data-nav="findings" href="#/findings">Findings</a>
        <a data-nav="assets" href="#/assets">Assets</a>
      </nav>
      <div class="account">
        <span class="org">${me?.organization ?? ''}</span>
        <span class="muted">${me?.email ?? ''}</span>
        <button class="link" id="logout" type="button">Sign out</button>
      </div>
    </aside>
    <main id="main" tabindex="-1"></main>`);
  $('#logout').addEventListener('click', () => {
    auth.clear();
    me = null;
    location.hash = '#/login';
  });
}

async function route(): Promise<void> {
  const path = location.hash.replace(/^#/, '').split('?')[0] || '/dashboard';

  if (!auth.token) {
    me = null;
    if (path !== '/login') { location.hash = '#/login'; return; }
    document.title = 'Sign in – VulnRadar';
    await renderLogin(app);
    return;
  }
  if (path === '/login') { location.hash = '#/dashboard'; return; }

  if (!me || !$('#main')) {
    try {
      me = await api.me();
    } catch {
      auth.clear();
      location.hash = '#/login';
      return;
    }
    renderShell();
  }
  const main = $('#main');
  const match = routes.map((r) => ({ r, m: path.match(r.pattern) })).find((x) => x.m);
  for (const a of document.querySelectorAll<HTMLAnchorElement>('[data-nav]')) {
    a.toggleAttribute('aria-current', a.dataset.nav === match?.r.nav);
  }
  if (!match) {
    mount(main, html`<div class="page"><h1>Page not found</h1><p><a href="#/dashboard">Go to the overview</a></p></div>`);
    return;
  }
  document.title = `${match.r.title} – VulnRadar`;
  mount(main, html`<div class="page loading" aria-busy="true">Loading…</div>`);
  try {
    await match.r.view(main, match.m!.slice(1));
  } catch (err) {
    mount(main, html`<div class="page"><h1>Could not load this page</h1><p class="error">${errorText(err)}</p>
      <p><button type="button" class="btn" onclick="location.reload()">Reload</button></p></div>`);
  }
  main.focus({ preventScroll: true });
}

window.addEventListener('hashchange', route);
route();
