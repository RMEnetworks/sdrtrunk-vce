// Reuse map: Administration sections, shared toggle/text fields, the page form workflow
// and confirmation dialog own the UI. The provider's identity never reaches this page.
const ROOT = '/api/v1/admin/oidc';
const START = '/api/v1/auth/oidc/start';
const TIMEOUT_MS = 35_000;

const OUTCOMES = Object.freeze({
  success: 'Single sign-on is linked to this account.',
  expired: 'That sign-in expired or was started in another browser. Try again.',
  cancelled: 'Sign-in was cancelled.',
  busy: 'Sign-in is busy. Wait a moment, then try again.',
  provider_error: 'The sign-in provider’s response could not be accepted. Ask the administrator to check the application log.',
  not_allowed: 'Your provider account is not in the group allowed to use this receiver.',
  not_linked: 'No VCE account is linked to that identity. Sign in with your password, then link it in My Settings › Sign-in.',
  username_unavailable: 'An account could not be created because that username is taken or unavailable. ' +
    'If the account is yours, sign in with your password and link it in My Settings › Sign-in.',
  account_limit: 'An account could not be created because the account limit has been reached.',
  identity_in_use: 'That identity is already linked to another VCE account.'
});

export function singleSignOnOutcomeMessage(outcome) {
  return Object.hasOwn(OUTCOMES, outcome) ? OUTCOMES[outcome] : '';
}

/** Only an absolute web address may replace the page. */
export function authorizationUrl(value) {
  const url = new URL(String(value || ''));
  if (!['https:', 'http:'].includes(url.protocol)) throw new Error('The sign-in address is invalid.');
  return url.href;
}

async function start(requestJson, purpose, assign) {
  const result = await requestJson(START, { method: 'POST', body: { purpose }, csrf: purpose === 'link',
    page: false, timeoutMs: TIMEOUT_MS });
  assign(authorizationUrl(result?.authorization_url));
}

function startButton({ node, requestJson, label, purpose, message, className,
  assign = (url) => window.location.assign(url) }) {
  const button = node('button', className, label);
  button.type = 'button';
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled = true;
    message.textContent = 'Opening the sign-in provider…';
    try {
      await start(requestJson, purpose, assign);
    } catch (error) {
      message.textContent = error?.message || 'Single sign-on could not be started.';
      button.disabled = false;
    }
  });
  return button;
}

export function createSingleSignOnButton({ node, requestJson, label, message, assign }) {
  const actions = node('div', 'admin-form-actions');
  actions.append(startButton({ node, requestJson, label: `Sign in with ${label}`, purpose: 'sign_in', message,
    className: 'ui-button ui-button-secondary', assign }));
  return actions;
}

export function createSingleSignOnLink({ node, requestJson, confirmAction, label, linked, notice = '', onUnlinked, assign }) {
  const host = node('div', 'ui-settings-field');
  const message = node('div', 'admin-form-message', notice);
  message.setAttribute('role', 'status');
  host.append(node('p', 'ui-settings-intro', linked ?
    `You can sign in to this account with ${label}. If it has a VCE password, that works too.` :
    `Link your ${label} identity to sign in to this account without its password.`));
  const actions = node('div', 'admin-form-actions');
  if (linked) {
    const unlink = node('button', 'ui-button ui-button-secondary', 'Unlink');
    unlink.type = 'button';
    unlink.id = 'single-sign-on-unlink';
    unlink.addEventListener('click', () => void confirmAction(
      `Unlink ${label}? You will need this account’s VCE password to sign in. If you never had one, ask the administrator to set it first.`, {
        title: 'Unlink single sign-on', confirmLabel: 'Unlink', pending: 'Unlinking…',
        returnFocusSelector: '#single-sign-on-unlink',
        onConfirm: () => requestJson('/api/v1/auth/oidc/link', { method: 'DELETE' })
      }).then((accepted) => accepted ? onUnlinked?.() : null));
    actions.append(unlink);
  } else {
    actions.append(startButton({ node, requestJson, label: `Link ${label}`, purpose: 'link', message,
      className: 'ui-button ui-button-primary', assign }));
  }
  host.append(message, actions);
  return host;
}

/** Returns null when this receiver does not offer single sign-on. */
export async function createSingleSignOnSettings({ node, section, sectionActionHost, formField, uiToggleField, setUiToggle,
  createFormWorkflow, confirmAction, requestJson, isCurrent = () => true, onChanged = () => {},
  origin = window.location.origin }) {
  let saved;
  try {
    saved = await requestJson(ROOT, { csrf: false });
  } catch (error) {
    if (error?.status === 404) return null;
    return section('Single sign-on', node('div', 'error', error?.message || 'Single sign-on could not be loaded.'));
  }
  const body = node('div', 'admin-section-body');
  const test = node('button', 'ui-button ui-button-secondary', 'Test provider');
  test.type = 'button';
  const panel = section('Single sign-on', body, sectionActionHost(test));
  panel.dataset.singleSignOn = '';
  const form = node('form', 'admin-form settings-page-form ui-settings-form ui-form-section');
  const text = (value, { placeholder = '', type = 'text', maximum = 512 } = {}) => {
    const input = node('input');
    input.type = type;
    input.value = value || '';
    input.placeholder = placeholder;
    input.maxLength = maximum;
    input.autocomplete = type === 'password' ? 'new-password' : 'off';
    input.spellcheck = false;
    return input;
  };
  const enabledField = uiToggleField('Allow single sign-on', saved.enabled, 'Allow single sign-on',
    'Adds an OpenID Connect button to the sign-in form. VCE passwords keep working.');
  const createField = uiToggleField('Create accounts automatically', saved.create_accounts,
    'Create accounts automatically', 'Gives new people user access the first time they sign in. Without a required ' +
      'group, this includes everyone your provider lets sign in.');
  const enabled = enabledField.querySelector('input');
  const createAccounts = createField.querySelector('input');
  const fields = {
    display_name: text(saved.display_name, { placeholder: 'Authentik', maximum: 64 }),
    public_url: text(saved.public_url || origin, { placeholder: 'https://vce.example.com' }),
    issuer: text(saved.issuer, { placeholder: 'https://id.example.com/application/o/vce/', maximum: 1024 }),
    client_id: text(saved.client_id),
    client_secret: text('', { type: 'password', maximum: 4096 }),
    scopes: text(saved.scopes),
    required_group: text(saved.required_group, { maximum: 256 }),
    groups_claim: text(saved.groups_claim, { maximum: 256 })
  };
  Object.entries(fields).forEach(([name, input]) => { input.name = name; });
  const callback = node('code', 'mono');
  const callbackField = node('div', 'admin-form-field ui-field');
  callbackField.append(node('span', 'admin-form-label ui-field-label', 'Redirect URI'), callback,
    node('small', 'admin-form-help ui-field-detail', 'Register this exact address with your provider.'));
  const syncCallback = () => {
    callback.textContent = `${fields.public_url.value.trim().replace(/\/$/, '')}${saved.callback_path}`;
  };
  fields.public_url.addEventListener('input', syncCallback);
  const secretField = formField('Client secret', fields.client_secret, 'Leave blank for a public client.');
  const removeField = uiToggleField('Remove saved client secret', false);
  const removeSecret = removeField.querySelector('input');
  const syncSecret = () => {
    removeField.hidden = !saved.client_secret_saved;
    fields.client_secret.placeholder = saved.client_secret_saved ? 'Saved. Enter a new value to replace it' : '';
  };
  const save = node('button', 'ui-button ui-button-primary', 'Save');
  save.type = 'submit';
  const feedback = node('div', 'admin-form-message');
  const footer = node('div', 'settings-form-footer');
  const actions = node('div', 'admin-form-actions');
  actions.append(save);
  footer.append(feedback, actions);
  form.append(enabledField, formField('Button name', fields.display_name, 'Shown as “Sign in with …”.'),
    formField('VCE address', fields.public_url, 'The address people use to open VCE. Single sign-on works only there.'),
    callbackField,
    formField('Issuer URL', fields.issuer, 'Copy it exactly from your provider, including any final slash.'),
    formField('Client ID', fields.client_id), secretField, removeField, formField('Scopes', fields.scopes), createField,
    formField('Required group', fields.required_group, 'Optional. Applies to every single sign-on, including linked accounts.'),
    formField('Groups claim', fields.groups_claim), footer);
  const links = node('div', 'admin-section-body');
  body.append(form, links);
  const draft = () => ({ enabled: enabled.checked, create_accounts: createAccounts.checked,
    ...Object.fromEntries(Object.entries(fields).map(([name, input]) => [name, input.value.trim()])
      .filter(([name]) => name !== 'client_secret')),
    ...(fields.client_secret.value ? { client_secret: fields.client_secret.value } :
      removeSecret.checked ? { client_secret: '' } : {}) });
  let baseline = JSON.stringify(draft());
  const workflow = createFormWorkflow({ form, submit: save, feedback,
    changed: () => JSON.stringify(draft()) !== baseline, hideCleanSubmit: false });

  function drawLinks() {
    const usernames = Array.isArray(saved.linked_usernames) ? saved.linked_usernames : [];
    links.replaceChildren(...usernames.map((username) => {
      const row = node('div', 'ui-action-row');
      const unlink = node('button', 'ui-button ui-button-link', 'Unlink');
      unlink.type = 'button';
      unlink.setAttribute('aria-label', `Unlink ${username}`);
      unlink.addEventListener('click', () => void confirmAction(
        `Unlink ${username}? ${username === 'admin' ? 'The' : 'They will be signed out, and the'} account can then be ` +
          'used only with its VCE password.', {
          title: 'Unlink single sign-on', confirmLabel: 'Unlink', pending: 'Unlinking…',
          onConfirm: async () => {
            saved = await requestJson(`${ROOT}/links/${encodeURIComponent(username)}`, { method: 'DELETE' });
            if (isCurrent()) drawLinks();
            await onChanged();
          }
        }));
      row.append(node('span', '', `${username} is linked`), unlink);
      return row;
    }));
    links.hidden = !usernames.length;
  }
  function sync() {
    syncCallback();
    syncSecret();
    test.disabled = !saved.issuer;
    drawLinks();
  }
  test.addEventListener('click', async () => {
    if (workflow.isBusy() || test.disabled) return;
    test.disabled = true;
    workflow.showFeedback('loading', 'Checking the saved provider…');
    try {
      await requestJson(`${ROOT}/test`, { method: 'POST', body: {}, timeoutMs: TIMEOUT_MS });
      workflow.showFeedback('status', 'The saved provider answered and its issuer matches.');
    } catch (error) {
      workflow.showFeedback('error', error?.message || 'The provider could not be checked.');
    } finally { test.disabled = false; }
  });
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    await workflow.save(async () => { saved = await requestJson(ROOT, { method: 'PUT', body: draft() }); }, {
      saving: 'Saving single sign-on…',
      onSuccess: async () => {
        for (const [name, input] of Object.entries(fields)) input.value = name === 'client_secret' ? '' : saved[name];
        setUiToggle(removeSecret, false);
        baseline = JSON.stringify(draft());
        workflow.refresh();
        sync();
        workflow.showFeedback('status', 'Single sign-on saved.');
        await onChanged();
      },
      onError: (error) => ({ state: 'error', message: error?.message || 'Single sign-on could not be saved.' })
    });
  });
  sync();
  return panel;
}
