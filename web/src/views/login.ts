import { api, auth } from '../api';
import { $, errorText, html, mount } from '../ui';

export async function renderLogin(el: HTMLElement): Promise<void> {
  let mode: 'signin' | 'register' = 'signin';

  const draw = () => {
    mount(el, html`
      <div class="auth">
        <div class="auth-intro">
          <svg class="auth-mark" viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" /><circle cx="16" cy="16" r="6" /><circle class="blip" cx="23.5" cy="8.5" r="2.6" /></svg>
          <h1>VulnRadar</h1>
          <p>Know which published vulnerabilities affect the software on your machines, and fix the dangerous ones first.</p>
        </div>
        <form class="auth-form" novalidate>
          <h2>${mode === 'signin' ? 'Sign in' : 'Create an account'}</h2>
          ${mode === 'register' ? html`<label>Organisation<input name="organization" required minlength="2" autocomplete="organization" /></label>` : ''}
          <label>E-mail<input name="email" type="email" required autocomplete="email" /></label>
          <label>Password<input name="password" type="password" required minlength="${mode === 'register' ? 8 : 1}"
            autocomplete="${mode === 'signin' ? 'current-password' : 'new-password'}" />
            ${mode === 'register' ? html`<small>At least 8 characters</small>` : ''}</label>
          <p class="error" id="auth-error" role="alert"></p>
          <button class="btn btn-primary" type="submit">${mode === 'signin' ? 'Sign in' : 'Create account'}</button>
          <p class="switch">${mode === 'signin'
            ? html`New here? <button type="button" class="link" id="switch">Create an account</button>`
            : html`Already registered? <button type="button" class="link" id="switch">Sign in</button>`}</p>
        </form>
      </div>`);

    $('#switch', el).addEventListener('click', () => { mode = mode === 'signin' ? 'register' : 'signin'; draw(); });
    const form = $<HTMLFormElement>('form', el);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!form.reportValidity()) return;
      const data = Object.fromEntries(new FormData(form)) as Record<string, string>;
      const button = $<HTMLButtonElement>('button[type=submit]', form);
      button.disabled = true;
      try {
        const res = mode === 'signin'
          ? await api.login(data.email, data.password)
          : await api.register(data.organization, data.email, data.password);
        auth.set(res.access_token);
        location.hash = '#/dashboard';
      } catch (err) {
        $('#auth-error', el).textContent = errorText(err);
        button.disabled = false;
      }
    });
    $<HTMLInputElement>('input', form).focus();
  };
  draw();
}
