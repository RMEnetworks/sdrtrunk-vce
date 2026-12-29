/* Copyright (C) 2026 Dennis Sheirer. Licensed under GPL-3.0-or-later. */
'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

function node(tag, className = '', text = '') {
  const listeners = {};
  return { tag, className, textContent: text, children: [], disabled: false,
    append(...items) { this.children.push(...items); }, setAttribute() {},
    addEventListener(name, listener) { listeners[name] = listener; }, click: () => listeners.click() };
}

(async () => {
  const file = path.resolve(process.argv[2] || path.join(__dirname,
    '../../../../stats-web/assets/features/single-sign-on.js'));
  const { authorizationUrl, createSingleSignOnButton, createSingleSignOnLink, createSingleSignOnSettings,
    singleSignOnOutcomeMessage } = await import(pathToFileURL(file).href);

  assert.match(singleSignOnOutcomeMessage('not_linked'), /My Settings/);
  for (const value of ['<b>', 'constructor', '', null]) assert.equal(singleSignOnOutcomeMessage(value), '');
  assert.equal(authorizationUrl('https://id.example.com/a?b=1'), 'https://id.example.com/a?b=1');
  assert.throws(() => authorizationUrl('javascript:alert(1)'));
  assert.throws(() => authorizationUrl(null));

  const calls = [];
  const opened = [];
  const requestJson = async (url, options) => {
    calls.push({ url, options });
    return { authorization_url: 'https://id.example.com/authorize' };
  };
  const message = node('div');
  await createSingleSignOnButton({ node, requestJson, label: 'Home ID', message, assign: url => opened.push(url) })
    .children[0].click();
  assert.equal(calls[0].url, '/api/v1/auth/oidc/start');
  assert.deepEqual([calls[0].options.body, calls[0].options.csrf], [{ purpose: 'sign_in' }, false]);
  assert.deepEqual(opened, ['https://id.example.com/authorize']);

  const link = createSingleSignOnLink({ node, requestJson, label: 'Home ID', linked: false, assign: url => opened.push(url) });
  await link.children.at(-1).children[0].click();
  assert.deepEqual([calls[1].options.body, calls[1].options.csrf], [{ purpose: 'link' }, true]);

  const failed = createSingleSignOnButton({ node, label: 'Home ID', message, assign: url => opened.push(url),
    requestJson: async () => { throw new Error('Open VCE at https://vce.example.com'); } }).children[0];
  await failed.click();
  assert.equal(message.textContent, 'Open VCE at https://vce.example.com');
  assert.equal(failed.disabled, false);
  assert.equal(opened.length, 2);

  assert.equal(await createSingleSignOnSettings({ origin: 'https://vce.example.com',
    requestJson: async () => { throw Object.assign(new Error('Not found'), { status: 404 }); } }), null);
})().catch((error) => { console.error(error); process.exit(1); });
