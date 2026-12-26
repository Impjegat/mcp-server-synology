// The script of the broker's sign-in page (`_PASSKEY_JS` in src/private_auth/app.py), run
// with a stand-in browser: when it asks for the passkey by itself, and that it gives up on
// a prompt nobody answers before the browser covers the page with its own error box.
// Run with: node --test desktop/tests/passkey.test.js
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const APP = path.join(__dirname, '..', '..', 'src', 'private_auth', 'app.py');
const SCRIPT = /^_PASSKEY_JS = """\r?\n([\s\S]*?)^"""/m
  .exec(fs.readFileSync(APP, 'utf8'))[1]
  .replaceAll('\\\\', '\\');

const settle = () => new Promise((done) => setImmediate(done));

/** Load the sign-in page. `asked` gets each request, which stays open until it is aborted
 *  or its `fail` is called; `timers` holds the page's own timers. */
async function open({ search = '', embedded = true } = {}) {
  const asked = [];
  const timers = new Map();
  const msg = { textContent: '', hidden: true };
  let click;
  let ready;
  const button = { addEventListener: (_, run) => { click = run; } };
  const context = {
    AbortController, atob, btoa, Uint8Array,
    location: { search, href: '/' + search },
    setTimeout: (run, ms) => { const id = timers.size + 1; timers.set(id, { run, ms }); return id; },
    clearTimeout: (id) => timers.delete(id),
    fetch: async () => ({
      status: 200,
      json: async () => ({
        state: 's',
        options: { challenge: 'AAAA', timeout: 60000, allowCredentials: [{ id: 'AAAA', transports: ['internal'] }] },
      }),
    }),
    navigator: {
      credentials: {
        get: (request) => new Promise((_, reject) => {
          asked.push({ ...request, fail: () => reject(new Error('refused')) });
          request.signal.addEventListener('abort', () => reject(request.signal.reason));
        }),
      },
    },
    document: {
      addEventListener: (_, run) => { ready = run; },
      getElementById: (id) => ({ signin: button, msg })[id] || null,
      body: { classList: { contains: (name) => name === 'embedded' && embedded } },
    },
  };
  vm.runInNewContext(SCRIPT, context);
  ready();
  await settle();
  return { asked, timers, msg, press: async () => { click(); await settle(); } };
}

test('the app asks by itself on the first sign-in, a browser does not', async () => {
  assert.equal((await open()).asked.length, 1);
  assert.equal((await open({ embedded: false })).asked.length, 0);
});

test('after a sign-in ended the page waits for its button', async () => {
  const page = await open({ search: '?m=ended' });
  assert.equal(page.asked.length, 0);
  await page.press();
  assert.equal(page.asked.length, 1);
});

test('an unanswered prompt is given up before the browser shows its own error box', async () => {
  const page = await open();
  const [timer] = page.timers.values();
  assert.ok(timer.ms < page.asked[0].publicKey.timeout, 'the page must give up first');
  timer.run();
  await settle();
  assert.equal(page.asked[0].signal.aborted, true);
  assert.equal(page.msg.hidden, false);
  // Nobody refused it, so the next try still goes straight to the fingerprint.
  await page.press();
  assert.deepEqual([...page.asked[1].publicKey.allowCredentials[0].transports], ['internal']);
});

test('a refused prompt leaves no timer, and the next one offers every device', async () => {
  const page = await open();
  page.asked[0].fail();
  await settle();
  assert.equal(page.timers.size, 0);
  await page.press();
  assert.equal(page.asked[1].publicKey.allowCredentials[0].transports, undefined);
});

test('pressing the button again replaces the open prompt without calling it a failure', async () => {
  const page = await open();
  await page.press();
  assert.equal(page.asked.length, 2);
  assert.equal(page.asked[0].signal.aborted, true);
  assert.equal(page.asked[1].signal.aborted, false);
  assert.equal(page.msg.hidden, true);
  assert.equal(page.timers.size, 1);
});
