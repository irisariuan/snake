// Smoke test: every main screen of the UI renders against the fake engine
// (internal/api/ui_harness_test.go), with no script errors and no failed
// API calls. It checks that screens come up with the harness's data, not
// the details of each control.
import { test, expect } from '@playwright/test';

const TOKEN = 'testtoken';

// Collects page errors, console errors and failed /api/ calls for one test.
function watch(page) {
  const problems = [];
  page.on('pageerror', (e) => problems.push('page error: ' + e.message));
  page.on('console', (m) => {
    // The daemon answers /favicon.ico with 401 (no token); browsers ask anyway.
    if (m.type() !== 'error' || /\/favicon\.ico$/.test(m.location().url)) return;
    problems.push('console error: ' + m.text() + ' at ' + m.location().url);
  });
  page.on('response', (r) => {
    if (new URL(r.url()).pathname.startsWith('/api/') && r.status() >= 400) problems.push(`HTTP ${r.status()} ${r.request().method()} ${r.url()}`);
  });
  page.on('requestfailed', (r) => {
    // The live viewer's stream ends by being aborted ("Stop watching").
    const why = (r.failure() || {}).errorText;
    if (new URL(r.url()).pathname === '/api/mitm/live' && why === 'net::ERR_ABORTED') return;
    problems.push('request failed: ' + r.url() + ' ' + why);
  });
  // A prompt() or confirm() would mean the token was refused or a click
  // asked for something destructive; fail instead of hanging.
  page.on('dialog', (d) => { problems.push(`unexpected ${d.type()}: ${d.message()}`); d.dismiss(); });
  return problems;
}

async function open(page) {
  await page.goto('/#token=' + TOKEN);
  await expect(page.locator('#snake .tabs')).toBeVisible();
  await expect(page.locator('#snake')).not.toContainText('Loading...');
}

function tab(page, name) {
  return page.locator('#snake .tabs .tab', { hasText: name });
}

// Where each page is: its place and, when the place has several, its button.
const PAGES = {
  Exits: ['Exits', 'exits'], Tunnels: ['Exits', 'tunnels'],
  'Rule lists': ['Library', 'lists'], Extensions: ['Library', 'extensions'], Learnings: ['Activity', 'learn'], Diagnostics: ['Activity', 'diag'], 'Live viewer': ['Activity', 'live'],
  'Devices & groups': ['Devices', 'devices'], 'Snake Apps': ['Devices', 'apps'], 'Snakey server': ['Devices', 'server'], Interception: ['Settings', 'overview'], Import: ['Settings', 'import'],
};
async function go(page, name) {
  const [place, key] = PAGES[name] || [name];
  await tab(page, place).click();
  await expect(tab(page, place)).toHaveClass(/\bon\b/);
  if (key) await section(page, key);
}

// Opens one page of the current place (the chips or the side column).
async function section(page, key) {
  const b = page.locator('#snake .subnav .subtab[data-sub=' + key + ']');
  await b.click();
  await expect(page.locator('#snake .subnav .subtab[data-sub=' + key + ']')).toHaveClass(/\bon\b/);
}

// The UI's dropdowns are buttons that open a list (src/scripts/controls.js);
// the value chosen is in data-value.
async function choose(dd, value) {
  await dd.click();
  await dd.page().locator('#snake .dd-pop [role=option][data-value="' + value + '"]').click();
  await expect(dd).toHaveAttribute('data-value', value);
}
// The choices of a dropdown, as "group: value value" per group.
async function choices(dd) {
  await dd.click();
  const list = dd.page().locator('#snake .dd-pop');
  await expect(list).toBeVisible();
  const out = await list.locator('.dd-list').evaluate((pop) => [...pop.children].map((c) => c.getAttribute('role') === 'group'
    ? c.getAttribute('aria-label') + ': ' + [...c.querySelectorAll('[role=option]')].map((o) => o.dataset.value).join(' ')
    : c.dataset.value));
  await dd.press('Escape');
  await expect(list).toHaveCount(0);
  return out;
}
// The labels of a dropdown's choices.
async function labels(dd) {
  await dd.click();
  const out = await dd.page().locator('#snake .dd-pop [role=option]').allTextContents();
  await dd.press('Escape');
  return out;
}

let problems;
test.beforeEach(({ page }) => { problems = watch(page); });
test.afterEach(() => { expect(problems, problems.join('\n')).toEqual([]); });

test('loads with the token from the URL and hides it', async ({ page }) => {
  await open(page);
  await expect(page).toHaveURL(/\/$/);
  expect(await page.evaluate(() => localStorage.getItem('snake_token'))).toBe(TOKEN);
  await expect(page.locator('#snake h2')).toContainText('Snake: split tunnelling');
  await expect(page.getByRole('button', { name: 'Emergency disable' })).toBeVisible();
  await expect(page.locator('#snake .tabs .tab')).toHaveText(['Overview', 'Activity', 'Policies', 'Exits', 'Library', 'Devices', 'Settings']);
});

test('Status shows tunnel health, policies and events', async ({ page }) => {
  await open(page);
  await expect(tab(page, 'Overview')).toHaveClass(/\bon\b/);
  const body = page.locator('#snake');
  await expect(body).toContainText('WAN 198.51.100.20');
  await expect(body).toContainText('wgc1');
  await expect(body).toContainText('203.0.113.9');
  await expect(body).toContainText('ovx1 (Paris)');
  await expect(body).toContainText('interface down');
  await expect(body).toContainText('Netflix US');
  for (const h of ['Tunnels', 'Policies', 'Events']) await expect(body.locator('h3', { hasText: h })).toBeVisible();
  for (const b of ['Re-check tunnels', 'Re-check speed', 'Restart tunnels', 'Re-apply rules']) await expect(page.getByRole('button', { name: b })).toBeVisible();
});

test('A policy\'s tunnel can be chosen by hand, for a time or permanently, and given back', async ({ page }) => {
  const problems = watch(page);
  await open(page);
  const row = page.locator('#snake tr', { has: page.locator('b', { hasText: 'Netflix US' }) });
  await expect(row.locator('.badge').first()).toContainText('wgc1');
  await row.getByRole('button', { name: 'Choose tunnel…' }).click();
  const dlg = page.locator('#snake dialog');
  await expect(dlg).toContainText('Choose the tunnel of Netflix US');
  // Escape closes the open list, not the dialog around it.
  await dlg.getByLabel('Tunnel', { exact: true }).click();
  await page.keyboard.press('Escape');
  await expect(page.locator('#snake .dd-pop')).toHaveCount(0);
  await expect(dlg).toBeVisible();
  await choose(dlg.getByLabel('Tunnel', { exact: true }), 'ovx1');
  await expect(dlg.getByLabel('How long')).toHaveAttribute('data-value', '3600');
  if (process.env.SNAKE_SHOTS) await page.screenshot({ path: process.env.SNAKE_SHOTS + '/choose-tunnel.png' });
  await dlg.getByRole('button', { name: 'Use this tunnel' }).click();
  // Not usable in the harness: the policy expects another country. It
  // stays where it is and the page says why.
  await expect(row.locator('[data-override=ovx1]')).toContainText('it is not usable now');
  await expect(row.locator('.badge').first()).toContainText('wgc1');
  await row.getByRole('button', { name: 'Choose tunnel…' }).click();
  await choose(dlg.getByLabel('Tunnel', { exact: true }), 'wgc1');
  await choose(dlg.getByLabel('How long'), 'permanent');
  await dlg.getByRole('button', { name: 'Use this tunnel' }).click();
  await expect(row.locator('[data-override=wgc1]')).toContainText('Chosen by hand, until you take it back');
  if (process.env.SNAKE_SHOTS) await page.screenshot({ path: process.env.SNAKE_SHOTS + '/chosen.png', fullPage: true });
  await row.getByRole('button', { name: 'Back to automatic' }).click();
  await expect(row.locator('[data-override]')).toHaveCount(0);
  await row.getByRole('button', { name: 'Reconsider' }).click();
  await expect(page.locator('#snake .toast', { hasText: 'choosing again' })).toBeVisible();
  await page.getByRole('button', { name: 'Reconsider tunnels' }).click();
  await expect(row.locator('.badge').first()).toContainText('wgc1');
  expect(problems).toEqual([]);
});

test('Policies lists policies and opens the editor', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const body = page.locator('#snake');
  for (const p of ['Netflix US', 'Disney UK TV', 'Console']) await expect(body).toContainText(p);
  await expect(page.getByRole('button', { name: '+ New policy' })).toBeVisible();
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  await expect(body).toContainText('Tunnels (failover order)');
  await expect(body).toContainText('Disconnect when idle');
  await expect(body).toContainText('Kill switch');
  expect(await labels(page.getByLabel('Tunnel to add'))).toContain('wgx1 (Tokyo)');
  // What a blocked connection looks like to the device is a policy's choice.
  expect(await labels(page.getByLabel('Blocked connections'))).toEqual(['Refuse (default)', 'Pretend to connect']);
  // Opening the editor changes nothing until a field is edited.
  await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
});

test('The policy editor edits content rules', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const card = page.locator('#content-card');
  await expect(card).toContainText('No content rules.');
  // Closed until asked for, with a summary of what is inside.
  await expect(card.getByRole('button', { name: 'Add content rule' })).toBeHidden();
  await expect(card.locator('summary')).toContainText('none');
  await card.locator('summary').click();
  await card.getByRole('button', { name: 'Add content rule' }).click();
  const rule = card.locator('[data-content-rule="0"]');
  await rule.getByLabel('Pattern').fill('tracking-id');
  await rule.getByLabel('Pattern').blur();
  // The replacement only shows for the replace action.
  await expect(rule.getByLabel('Replacement')).toBeHidden();
  await choose(rule.getByLabel('Action'), 'replace');
  await rule.getByLabel('Replacement').fill('none');
  await rule.getByLabel('Replacement').blur();
  // The address belongs to the request: choosing it switches to upload.
  await choose(rule.getByLabel('Where'), 'url');
  await expect(card.locator('[data-content-rule="0"]').getByLabel('Direction')).toHaveAttribute('data-value', 'upload');
  // A rule can be limited to a path on a site.
  await card.locator('[data-content-rule="0"]').getByLabel('Sites').fill('www.example.com/helloworld, !www.example.com/helloworld/private');
  await card.locator('[data-content-rule="0"]').getByLabel('Sites').blur();
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const again = page.locator('#content-card [data-content-rule="0"]');
  await expect(again.getByLabel('Pattern')).toHaveValue('tracking-id');
  await expect(again.getByLabel('Action')).toHaveAttribute('data-value', 'replace');
  await expect(again.getByLabel('Replacement')).toHaveValue('none');
  await expect(again.getByLabel('Sites')).toHaveValue('www.example.com/helloworld, !www.example.com/helloworld/private');
});

// Every policy has its own sites to intercept, and so have the connections
// that no policy takes.
test('A policy and the rest have their own sites to intercept', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  let card = page.locator('#mitm-card');
  await expect(card.locator('summary')).toContainText('none');
  await card.locator('summary').click();
  await page.locator('#pol-mitm-rules').fill('session:a.example');
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(card).toBeVisible(); // refused
  await expect(card.locator('.redit-issue')).toHaveCount(1);
  await page.locator('#pol-mitm-rules').fill('films.example\n!bank.example\n\nrecord:*;text:x');
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(card).toHaveCount(0);
  await expect(page.locator('#snake table').first()).toContainText('MITM: 1 listed, 1 excluded');
  await page.locator('#mitm-rest summary').click();
  await page.locator('#mitm-domains').fill('*');
  await go(page, 'Interception');
  await expect(page.locator('#mitm-overview')).toContainText('every site');
  await section(page, 'sites');
  const row = page.locator('#mitm-lists tr').nth(1);
  await expect(row).toContainText('1 listed, 1 excluded');
  await row.getByRole('button', { name: 'Edit' }).click();
  card = page.locator('#mitm-card');
  await expect(card.locator('#pol-mitm-rules')).toHaveValue('films.example\n!bank.example\nrecord:*;text:x');
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  const put = page.waitForRequest((q) => q.method() === 'PUT' && q.url().endsWith('/api/settings'));
  await page.route('**/api/settings', (route) => (route.request().method() === 'PUT' ? route.fulfill({ json: {} }) : route.continue()));
  await page.getByRole('button', { name: 'Save & apply' }).click();
  const sent = (await put).postDataJSON();
  expect(sent.policies[0].mitm).toEqual(['films.example', '!bank.example', 'record:*;text:x']);
  expect(sent.mitm).toMatchObject({ domains: [], site_rules: ['*'] });
  expect(sent.network.platform.mitm).toMatchObject({ quoted_sites: true, named_stars: true });
});

test('A policy opens the sites that its redirect: rules need', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const card = page.locator('#mitm-card'), needs = page.locator('#pol-mitm-needs'), auto = page.locator('#pol-mitm-auto');
  await card.locator('summary').click();
  await expect(needs).toContainText('No site of this policy needs it now.');
  await expect(auto).not.toBeChecked(); // a policy from before
  await page.locator('#pol-rules textarea, [data-group=pol-rules] textarea').first().fill('redirect:old.example;to:new.example\nredirect:192.0.2.0/24;to:new.example');
  await expect(needs.locator('[data-need=needed]')).toContainText('old.example');
  await expect(needs.locator('[data-need=address]')).toContainText('192.0.2.0/24');
  await auto.check();
  await expect(needs.locator('[data-need=auto], [data-need=off]')).toContainText('old.example');
  await page.locator('#pol-mitm-rules').fill('!old.example');
  await expect(needs.locator('[data-need=left_out]')).toContainText('old.example');
  await page.locator('#pol-mitm-rules').fill('');
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(page.locator('#snake table').first()).toContainText('MITM: those that redirect: rules need');
  const put = page.waitForRequest((q) => q.method() === 'PUT' && q.url().endsWith('/api/settings'));
  await page.route('**/api/settings', (route) => (route.request().method() === 'PUT' ? route.fulfill({ json: {} }) : route.continue()));
  await page.getByRole('button', { name: 'Save & apply' }).click();
  expect((await put).postDataJSON().policies[0].mitm_auto).toBe(true);
});

test('A MITM rule list is shared by policies, and a new version waits for a yes', async ({ page }) => {
  await open(page);
  await go(page, 'Rule lists');
  const box = page.locator('#snake');
  // One button for both kinds; what was typed goes along.
  await page.getByRole('button', { name: '+ New list' }).click();
  await choose(page.locator('#list-kind'), 'mitm');
  await expect(page.locator('#mitm-list-name')).toHaveValue('New list');
  await page.locator('#mitm-list-name').fill('Ads');
  await choose(page.locator('#list-kind'), '');
  await choose(page.locator('#list-kind'), 'mitm');
  await expect(page.locator('#mitm-list-name')).toHaveValue('Ads');
  await page.locator('#mitm-list-source').fill('https://lists.example/ads.txt');
  await page.locator('#mitm-list-rules').fill('ads.example\n!bank.example');
  await page.locator('#mitm-list-save button').click();
  const row = box.locator('tr[data-list=Ads]');
  await expect(row).toContainText('2 MITM rules');

  // A policy uses it, not saved yet: another name goes along.
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  await page.locator('#mitm-card summary').click();
  await page.locator('#pol-mitm-lists .pick-row', { hasText: 'Ads' }).locator('input').check();
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(page.locator('#snake table').first()).toContainText('MITM: 1 listed, 1 excluded');
  await go(page, 'Rule lists');
  await row.getByRole('button', { name: 'Edit' }).click();
  await page.locator('#mitm-list-name').fill('Ads 2');
  await page.locator('#mitm-list-save button').click();
  const now = box.locator('tr[data-list="Ads 2"]');
  await expect(now.locator('td').nth(2)).not.toContainText('unused');

  // The address has another version: what it changes shows, and the yes names it.
  const headers = { Authorization: 'Bearer ' + TOKEN };
  await page.route('**/api/mitm/lists/look*', async (route) => {
    const config = await (await page.request.get('/api/settings', { headers })).json();
    config.mitm_lists[0].waiting = { lines: ['ads.example', 'replace:shop.example;text:a;to:"<b>\u202e"'], mark: 'm1' };
    await route.fulfill({ json: { config, before: config.revision, left_out_count: 0 } });
  });
  await now.getByRole('button', { name: 'Refresh' }).click();
  await expect(now).toContainText('A new version waits for your yes.');
  await now.getByRole('button', { name: 'Review…' }).click();
  const review = page.locator('#mitm-review');
  await expect(review).toContainText('no longer leaves everything alone');
  await expect(review.locator('.xt-new')).toContainText('to:"<b>\\u{202e}"');
  await expect(review.locator('.xt-gone')).toContainText('!bank.example');
  let said;
  await page.route('**/api/mitm/lists/answer*', async (route) => {
    said = route.request().postDataJSON();
    const config = await (await page.request.get('/api/settings', { headers })).json();
    await route.fulfill({ json: { config, before: config.revision } });
  });
  await review.getByRole('button', { name: 'Use new version' }).click();
  await expect(review).toHaveCount(0);
  expect(said).toEqual({ name: 'Ads 2', mark: 'm1', yes: true });
  await page.request.delete('/api/mitm/lists?name=Ads%202', { headers });
});

test('An imported list opens as the kind that leaves out fewer lines', async ({ page }) => {
  await open(page);
  await go(page, 'Rule lists');
  const bring = async (name, text) => {
    const chosen = page.waitForEvent('filechooser');
    await page.getByRole('button', { name: 'Import file…' }).click();
    await (await chosen).setFiles({ name, mimeType: 'text/plain', buffer: Buffer.from(text) });
  };
  await bring('work.txt', 'a.example\nb.example\n');
  await expect(page.locator('#list-kind')).toHaveAttribute('data-value', '');
  await expect(page.locator('#snake')).toContainText('work');
  await page.getByRole('button', { name: 'Back' }).click();
  await bring('fix.txt', 'replace:a.example;text:a;to:b\nheader:b.example;set:X-A;to:1\n');
  await expect(page.locator('#list-kind')).toHaveAttribute('data-value', 'mitm');
  await expect(page.locator('#mitm-list-name')).toHaveValue('fix');
  await page.getByRole('button', { name: 'Back' }).click();
  await page.getByRole('button', { name: 'Discard' }).click();
  // An import as rules takes "!… # …" for a comment: the MITM card still gets that line.
  await bring('all.txt', '*\n!bank.example # never\n');
  await expect(page.locator('#list-kind')).toHaveAttribute('data-value', '');
  await choose(page.locator('#list-kind'), 'mitm');
  await expect(page.locator('#mitm-list-rules')).toHaveValue('*\n!bank.example # never');
  await page.getByRole('button', { name: 'Back' }).click();
  await page.getByRole('button', { name: 'Discard' }).click();
  // A list that the MITM card refuses stays one for the rules, and says why.
  await bring('no.txt', 'a.example\n!bank example\n');
  await page.locator('#list-kind').click();
  await page.locator('#snake .dd-pop [role=option][data-value="mitm"]').click();
  await expect(page.locator('#snake')).toContainText('This cannot be a list for the MITM card');
  await expect(page.locator('#list-kind')).toHaveAttribute('data-value', '');
  // The refusal is the answer that was asked for.
  expect(problems.filter((p) => !p.includes('/api/mitm/lists/read'))).toEqual([]);
  problems.length = 0;
});

// Settings from before the switch for ECH: only sites with ECH until the
// person says otherwise.
test('An earlier choice to intercept only sites with ECH can be taken back', async ({ page }) => {
  await page.route('**/api/settings', async (route) => {
    if (route.request().method() === 'PUT') return route.fulfill({ json: {} });
    const r = await route.fetch();
    const j = await r.json();
    j.mitm = { ...j.mitm, ech_only: true };
    await route.fulfill({ response: r, json: j });
  });
  await open(page);
  await go(page, 'Interception');
  await section(page, 'sites');
  await expect(page.locator('#mitm-ech')).toBeChecked();
  await expect(page.locator('#mitm-ech')).toBeDisabled();
  await page.locator('#mitm-ech-only').getByRole('button').click();
  await expect(page.locator('#mitm-ech-only')).toHaveCount(0);
  await page.locator('#mitm-ech').uncheck();
  const put = page.waitForRequest((q) => q.method() === 'PUT' && q.url().endsWith('/api/settings'));
  await page.getByRole('button', { name: 'Save & apply' }).click();
  const m = (await put).postDataJSON().mitm;
  expect(m.ech_as_sent).toBe(true);
  expect(m.ech_only).toBeUndefined();
});

// A policy can be offered to the snake app on devices: turning it on gives
// the policy a free tag, saved with the configuration.
test('A policy can be offered to the snake app on devices', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const row = page.locator('#snake #client-tag');
  await expect(row).toContainText('Offer to the Snake App on devices');
  await expect(row).not.toContainText('Tag ');
  await row.locator('input').check();
  await expect(row).toContainText('Tag 3.');
  await expect(row.locator('#client-key')).toContainText(/fingerprint: [0-9a-f]{4}( [0-9a-f]{4}){3}\./);
  // Which tunnels a device may pick itself: those of the policy.
  const picks = page.locator('#snake #client-tunnels');
  await expect(picks.locator('input')).toHaveCount(3);
  await picks.locator('label', { hasText: 'ovx1' }).locator('input').check();
  if (process.env.SNAKE_SHOTS) await page.screenshot({ path: process.env.SNAKE_SHOTS + '/client-tunnels.png', fullPage: true });
  await row.locator('input').uncheck();
  await expect(picks.locator('input')).toHaveCount(0);
  await row.locator('input').check();
  await expect(picks.locator('label', { hasText: 'ovx1' }).locator('input')).toBeChecked();
  await page.getByRole('button', { name: 'Update policy' }).click();
  const saved = page.waitForRequest((r) => r.url().endsWith('/api/settings') && r.method() === 'PUT');
  await page.getByRole('button', { name: 'Save & apply' }).click();
  const sent = (await saved).postDataJSON();
  expect(sent.policies[0].platform.client_tag).toBe(3);
  expect(sent.policies[0].platform.client_tunnels).toEqual([{ tunnel: 'ovx1' }]);
  await expect(page.locator('#snake .toast')).toContainText('Saved and applied');
});

// With a snakey tunnel an offered policy can keep the router and all devices
// on one tunnel; devices have nothing to pick then. The save is answered
// here: other tests go by the harness's configuration.
test('A policy can keep the router and all devices on one snakey tunnel', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const offer = page.locator('#snake #client-tag input'), sync = page.locator('#snake #client-sync input');
  const picks = page.locator('#snake #client-tunnels');
  if (!(await offer.isChecked())) await offer.check();
  await expect(sync).toHaveCount(0);
  await choose(page.getByLabel('Tunnel to add'), 'skx1');
  await page.getByRole('button', { name: 'Add backup' }).click();
  await expect(picks.locator('input')).toHaveCount(5); // the switch and four tunnels
  await sync.check();
  await expect(picks.locator('input')).toHaveCount(1);
  if (process.env.SNAKE_SHOTS) await picks.screenshot({ path: process.env.SNAKE_SHOTS + '/client-sync.png' });
  await sync.uncheck();
  await expect(picks.locator('input')).toHaveCount(5);
  await sync.check();
  await page.getByRole('button', { name: 'Update policy' }).click();
  let sent = null;
  await page.route('**/api/settings', (r) => {
    if (r.request().method() !== 'PUT') return r.fallback();
    sent = r.request().postDataJSON();
    return r.fulfill({ json: sent });
  });
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await expect.poll(() => sent && sent.policies[0].platform.client_sync).toBe(true);
});

// A device may copy the policies only with the four icons shown here for a
// few minutes; they are other ones each time and can be taken away.
test('Four icons let a device copy the policies', async ({ page }) => {
  await open(page);
  await go(page, 'Snake Apps');
  const box = page.locator('#snake #copy-window');
  await expect(box).toContainText('Shows four icons for 10 minutes');
  await box.getByRole('button', { name: 'Let a device copy' }).click();
  const icons = box.getByLabel(/^Icons: /);
  await expect(icons.locator('svg')).toHaveCount(4);
  await expect(box).toContainText('Enter these icons in the Snake App, in this order');
  await box.getByRole('button', { name: 'Stop copying' }).click();
  await expect(box.getByRole('button', { name: 'Let a device copy' })).toBeVisible();
  await expect(icons).toHaveCount(0);

  // What an app on a device does with the icons.
  const enter = (icons) => page.request.post('/api/client/policies', { headers: { 'X-Snake-Client': '1' }, data: { nonce: 'ab'.repeat(16), icons } });
  const press = async () => {
    const opened = page.waitForResponse((r) => r.url().endsWith('/api/copy-window') && r.request().method() === 'POST');
    await box.getByRole('button', { name: 'Let a device copy' }).click();
    const right = (await (await opened).json()).icons.map((i) => i.n);
    return { right, wrong: [(right[0] + 1) % 64, ...right.slice(1)] };
  };
  let n = await press();
  expect((await enter(n.wrong)).status()).toBe(403);
  expect((await enter(n.right)).status()).toBe(200);
  await expect(box).toContainText(/A device \(.+\) copied the policies/);
  n = await press();
  for (let i = 0; i < 3; i++) expect((await enter(n.wrong)).status()).toBe(403);
  await expect(box).toContainText('Copying was closed after three wrong tries');
  expect((await enter(n.right)).status()).toBe(403);
});

// A device that asks to follow the policies is allowed here, may change them
// only after a second question, and can be removed.
test('A device that asks may follow the policies, then change them', async ({ page }) => {
  await open(page);
  await go(page, 'Snake Apps');
  const box = page.locator('#snake #followers');
  const asks = box.locator('[data-asks]');
  await expect(asks).toContainText('“Pixel 8” asks to follow these policies.');
  await expect(asks).toContainText(/same code: ([0-9A-F]{4} ){4}[0-9A-F]{4}/);
  await asks.getByRole('button', { name: 'Allow', exact: true }).click();
  await expect(asks).toHaveCount(0);
  const row = box.locator('[data-follows]', { hasText: 'Pixel 8' });
  const may = row.getByRole('checkbox', { name: 'Pixel 8 may change these policies' });
  await expect(may).not.toBeChecked();
  await may.click({ force: true });
  await page.getByRole('button', { name: 'Allow changes' }).click();
  await expect(may).toBeChecked();
  await row.getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove', exact: true }).click();
  await expect(row).toHaveCount(0);
  await expect(box.locator('[data-follows]', { hasText: 'Work laptop' })).toBeVisible();
});

test('A redraw keeps the keyboard focus and the marked text', async ({ page }) => {
  await page.clock.install();
  await open(page);
  const focused = () => page.evaluate(() => document.activeElement.textContent);
  // A tab chosen with the keyboard keeps the focus.
  await tab(page, 'Policies').focus();
  await page.keyboard.press('Enter');
  await expect(tab(page, 'Policies')).toHaveAttribute('aria-current', 'page');
  expect(await focused()).toBe('Policies');
  await page.keyboard.press('Tab');
  expect(await focused()).toBe('Exits');
  // A policy moved twice goes up twice: the focus stays with it.
  await go(page, 'Policies');
  const names = () => page.locator('#snake table tr td:nth-child(2) b').allTextContents();
  const before = await names();
  await page.getByRole('button', { name: '↑' }).last().focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');
  expect(await names()).toEqual([before[before.length - 1], ...before.slice(0, -1)]);
  await page.getByRole('button', { name: 'Discard' }).click();
  await expect.poll(names).toEqual(before);
  await go(page, 'Overview');
  // The look every 10 seconds redraws the page: the same button, of the same policy.
  const redrawn = async () => {
    await page.locator('#snake h2').evaluate((e) => { e.dataset.old = '1'; });
    const seen = page.waitForResponse('**/api/status');
    await page.clock.fastForward(10_000);
    await seen;
  };
  const choose = page.getByRole('button', { name: 'Choose tunnel…' }).nth(1);
  await choose.focus();
  await redrawn();
  await expect(page.locator('#snake h2[data-old]')).toHaveCount(0);
  await expect(choose).toBeFocused();
  // Marked text stays; what stands still is shown at the next look.
  await page.evaluate(() => getSelection().selectAllChildren(document.querySelector('#snake .kv')));
  await redrawn();
  expect(await page.evaluate(() => String(getSelection()).length)).toBeGreaterThan(0);
  await expect(page.locator('#snake h2[data-old]')).toHaveCount(1);
  await page.evaluate(() => getSelection().removeAllRanges());
  await redrawn();
  await expect(page.locator('#snake h2[data-old]')).toHaveCount(0);
});

test('Re-apply and Save show that they work and take one press', async ({ page }) => {
  let calls = 0, go1 = [];
  const hold = async (route) => {
    if (route.request().method() === 'GET') return route.continue();
    calls++;
    await new Promise((done) => go1.push(done));
    return route.continue();
  };
  await page.route('**/api/apply', hold);
  await page.route('**/api/settings', hold);
  await open(page);
  const apply = page.locator('#reapply');
  await expect(apply).toHaveText('Re-apply rules');
  await apply.click();
  await expect(apply).toHaveText('Applying…');
  await apply.click();
  // A redraw meanwhile still shows it.
  await go(page, 'Policies');
  await go(page, 'Overview');
  await expect(apply).toHaveAttribute('aria-busy', 'true');
  await apply.click();
  expect(calls).toBe(1);
  go1.shift()();
  await expect(apply).toHaveText('Re-apply rules');
  await expect(page.locator('#snake .toast')).toContainText('Applied');

  await go(page, 'Policies');
  await page.locator('#snake table input.sw').first().click();
  const save = page.locator('#save-all');
  await save.click();
  await expect(save).toHaveText('Applying…');
  await expect.poll(() => calls).toBe(2);
  go1.shift()();
  await expect(save).toHaveCount(0);
  // As it was, for the tests after this one.
  await page.unroute('**/api/settings');
  await page.locator('#snake table input.sw').first().click();
  await save.click();
  await expect(save).toHaveCount(0);
});

test('Every field and column has a name for screen readers', async ({ page }) => {
  await open(page);
  for (const name of ['Policies', 'Exits', 'Tunnels', 'Rule lists', 'Extensions', 'Devices & groups', 'Snake Apps', 'Snakey server', 'Learnings', 'Diagnostics', 'Settings', 'Import']) {
    await go(page, name);
    const bare = await page.locator('#snake').evaluate((root) => [
      ...[...root.querySelectorAll('input, textarea, select')].filter((e) => !(e.getAttribute('aria-label') || '').trim() && !e.getAttribute('aria-labelledby')
        && ![...(e.labels || [])].some((l) => l.textContent.trim())),
      ...[...root.querySelectorAll('th')].filter((e) => !e.textContent.trim()),
    ].map((e) => e.outerHTML.slice(0, 120)));
    expect(bare, name).toEqual([]);
  }
});

test('On a phone the policies fit and the tabs take one line', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page);
  await go(page, 'Policies');
  const fits = await page.locator('#snake table.stack').evaluate((t) => t.scrollWidth <= t.parentElement.clientWidth);
  expect(fits).toBe(true);
  const row = page.locator('#snake table.stack tr').nth(1);
  const edit = await row.getByRole('button', { name: 'Edit', exact: true }).boundingBox();
  const del = await row.getByRole('button', { name: 'Delete', exact: true }).boundingBox();
  expect(Math.abs(edit.y - del.y)).toBeLessThan(2);
  expect((await page.locator('#snake .tabs').boundingBox()).height).toBeLessThan(50);
  for (const name of await page.locator('#snake .tabs .tab').allTextContents()) {
    await go(page, name);
    await expect(page.locator('#snake .tabs .tab.on')).toBeInViewport({ ratio: 0.99 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth), name).toBeLessThanOrEqual(390);
  }
  // A redraw of the same tab leaves the line where the person scrolled it.
  await go(page, 'Overview');
  const bar = page.locator('#snake .tabs');
  await bar.evaluate((e) => { e.scrollLeft = 20; e.dataset.old = '1'; });
  await page.locator('#recheck').click();
  await expect(page.locator('#snake .tabs[data-old]')).toHaveCount(0, { timeout: 15_000 });
  expect(await bar.evaluate((e) => e.scrollLeft)).toBe(20);
});

test('Policies share exits', async ({ page }) => {
  await open(page);
  await go(page, 'Exits');
  const card = (name) => page.locator('#snake [data-exit]').filter({ has: page.locator('b', { hasText: new RegExp('^' + name + '$') }) });
  const button = (where, name) => where.getByRole('button', { name, exact: true });
  const root = page.locator('#snake');
  const stored = async () => (await page.request.get('/api/settings', { headers: { Authorization: 'Bearer ' + TOKEN } })).json();
  const ways = (c) => c.policies.map((p) => [p.name, p.tunnels, p.kill_switch, p.leak]);
  const before = ways(await stored());
  // Exits of what the policies say: nothing goes another way.
  await button(page.locator('#make-exits'), 'Make exits').click();
  await expect(page.locator('#make-exits')).toHaveCount(0);
  await button(root, 'Save & apply').click();
  await expect(button(root, 'Save & apply')).toHaveCount(0);
  let c = await stored();
  expect(ways(c)).toEqual(before);
  const [first] = c.network.platform.exits, shares = c.policies.filter((p) => p.platform.exit === first.id).map((p) => p.name);
  expect(shares.length).toBeGreaterThan(0);
  expect(c.policies.every((p) => p.platform.exit)).toBe(true);

  // One change reaches all policies of the exit; another's name is refused.
  await button(card(first.name.replace(/[+.]/g, '\\$&')), 'Edit').click();
  await page.locator('#exit-name').fill('');
  await button(root, 'Update exit').click();
  await expect(page.locator('#exit-name')).toBeVisible();
  await page.locator('#exit-name').fill('Home exit');
  await page.getByRole('checkbox', { name: 'Kill switch' }).click();
  // Leaving asks first.
  await tab(page, 'Policies').click();
  const dlg = page.locator('#snake dialog.dlg');
  await expect(dlg).toContainText('Leave the exit you are editing?');
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await button(root, 'Update exit').click();
  await expect(card('Home exit')).toContainText(shares.join(', '));
  await button(root, 'Save & apply').click();
  await expect(button(root, 'Save & apply')).toHaveCount(0);
  c = await stored();
  for (const p of c.policies) expect(p.kill_switch, p.name).toBe(shares.includes(p.name) ? !first.kill_switch : before.find((b) => b[0] === p.name)[2]);

  // In a policy the exit takes the place of the tunnels and the leak card.
  await go(page, 'Policies');
  await root.locator('table tr').filter({ hasText: shares[0] }).getByRole('button', { name: 'Edit', exact: true }).click();
  await expect(page.locator('#pol-exit')).toHaveText(/Home exit/);
  await expect(page.locator('[data-group=pol-leak]')).toHaveCount(0);
  await choose(page.locator('#pol-exit'), '');
  await expect(page.locator('[data-group=pol-leak]')).toHaveCount(1);
  // Looking at an exit does not change what the policy said itself.
  const kill = page.getByRole('checkbox', { name: 'Kill switch' });
  const was = await kill.isChecked();
  await kill.click();
  await choose(page.locator('#pol-exit'), first.id);
  await choose(page.locator('#pol-exit'), '');
  await expect(kill).toBeChecked({ checked: !was });
  await button(root, 'Cancel').click();
  await dlg.getByRole('button', { name: 'Discard' }).click();

  // Without the exit its policies go on by settings of their own.
  await go(page, 'Exits');
  await button(card('Home exit'), 'Delete').click();
  await dlg.getByRole('button', { name: 'Delete' }).click();
  await button(root, 'Save & apply').click();
  await expect(button(root, 'Save & apply')).toHaveCount(0);
  const after = await stored();
  expect(ways(after)).toEqual(ways(c));
  expect(after.policies.filter((p) => shares.includes(p.name)).every((p) => !p.platform.exit)).toBe(true);

  // The tests after this one use the same router: no exits, and the old kill switch.
  for (const x of after.network.platform.exits || []) {
    await button(page.locator(`#snake [data-exit="${x.id}"]`), 'Delete').click();
    await dlg.getByRole('button', { name: 'Delete' }).click();
  }
  await go(page, 'Policies');
  for (const name of shares) {
    await root.locator('table tr').filter({ hasText: name }).getByRole('button', { name: 'Edit', exact: true }).click();
    await kill.click();
    await button(root, 'Update policy').click();
  }
  await button(root, 'Save & apply').click();
  await expect(button(root, 'Save & apply')).toHaveCount(0);
  expect(ways(await stored())).toEqual(before);
});

test('Leaving the policy editor asks only when something was changed', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const edit = () => page.locator('#snake table').getByRole('button', { name: 'Edit', exact: true }).first().click();
  const name = page.locator('#pol-name');
  const dlg = page.locator('#snake dialog.dlg');
  // Untouched: no question, by a tab or by Cancel.
  await edit();
  await expect(name).toBeVisible();
  await go(page, 'Exits');
  await go(page, 'Policies');
  await edit();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(name).toHaveCount(0);
  await expect(dlg).toHaveCount(0);
  // Changed: the question, and "Cancel" stays with the draft.
  await edit();
  await name.fill('Another name');
  await tab(page, 'Exits').click();
  await expect(dlg).toContainText('Leave the policy you are editing?');
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await expect(name).toHaveValue('Another name');
  await page.locator('#snake .row').getByRole('button', { name: 'Cancel', exact: true }).last().click();
  await dlg.getByRole('button', { name: 'Discard' }).click();
  await expect(name).toHaveCount(0);
  await expect(page.locator('#snake')).not.toContainText('Another name');
});

// With unsaved changes pending, "Save & apply" while a policy is open in
// the editor must not close the editor and lose what was typed there.
test('Save & apply keeps an open policy editor and its rule text', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const edit = page.getByRole('button', { name: 'Edit', exact: true }).first();
  await edit.click();
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
  await edit.click();
  const rules = page.locator('#snake textarea.redit-ta >> nth=0');
  await rules.fill('typed-but-not-updated.example');
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await expect(page.locator('#snake .toast')).toContainText('Finish the policy you are editing first');
  await expect(page.locator('#snake')).toContainText('Tunnels (failover order)');
  await expect(rules).toHaveValue('typed-but-not-updated.example');
});

// The answer of a save has the order that was sent: an editor opened on a
// policy that was moved meanwhile must not write over another one.
test('A policy opened during a save is put back in its own place', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const row = (n) => page.locator('#snake table tr').filter({ has: page.getByRole('button', { name: 'Edit', exact: true }) }).nth(n);
  const names = () => page.locator('#snake table tr td:nth-child(2) b').allTextContents();
  const before = await names();
  expect(before.length).toBeGreaterThan(1);
  await row(0).getByRole('button', { name: 'Edit', exact: true }).click();
  await page.locator('#pol-name').fill('Renamed first');
  await page.getByRole('button', { name: 'Update policy' }).click();
  let sent, answer, saved;
  const asked = new Promise((done) => { sent = done; });
  const held = new Promise((done) => { answer = done; });
  await page.route('**/api/settings', async (route) => {
    if (route.request().method() === 'PUT') {
      saved = route.request().postDataJSON();
      sent();
      await held;
    }
    await (saved ? route.fulfill({ json: saved }) : route.fallback());
  });
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await asked;
  await row(1).getByRole('button', { name: '↑' }).click();
  await row(0).getByRole('button', { name: 'Edit', exact: true }).click();
  await expect(page.locator('#pol-name')).toHaveValue(before[1]);
  answer();
  await expect(page.locator('#snake .toast')).toContainText('Saved and applied');
  await page.locator('#pol-name').fill('Renamed second');
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect.poll(async () => (await names()).slice(0, 2)).toEqual(['Renamed first', 'Renamed second']);
});

// The suggestions come from the daemon and open under the word; the focus
// stays in the text.
test('The rule editor suggests rule words, options and their values', async ({ page }) => {
  const problems = watch(page);
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const rules = page.locator('#snake textarea.redit-ta >> nth=0');
  const list = page.locator('#snake .sg-pop');
  const words = async () => { await expect(list).toBeVisible(); return list.locator('.sg-text').allTextContents(); };
  await rules.fill('example.com\n');
  await rules.press('Control+End');
  await rules.pressSequentially('dro');
  expect(await words()).toEqual(['drop:', 'drop[', 'drop[blockDNS=true]:']);
  await rules.press('ArrowDown');
  await rules.press('Enter');
  await expect(rules).toHaveValue('example.com\ndrop[');
  await expect(list).toContainText('what the app sees when it is blocked');
  // The list hangs under the bracket, not at the edge of the box.
  const box = await rules.boundingBox(), at = await list.boundingBox();
  expect(at.x).toBeGreaterThan(box.x + 30);
  expect(at.y).toBeGreaterThan(box.y + 36);
  expect(at.y).toBeLessThan(box.y + 60);
  await list.getByRole('option', { name: 'type=' }).click();
  await expect(list).toContainText('refused at once');
  await rules.press('Tab');
  await expect(list).toContainText('end the options');
  await rules.press('Enter');
  await expect(rules).toHaveValue('example.com\ndrop[type=reject]:');
  await expect(rules).toBeFocused();
  // Undo takes back what was put in, Escape closes the list only.
  await rules.press('Control+z');
  await expect(rules).toHaveValue('example.com\ndrop[type=reject');
  await rules.fill('session[share=');
  await expect(list).toHaveCount(0);
  await rules.press('Control+Space');
  expect(await words()).toEqual(['global', 'living-room', 'kids']);
  await rules.press('Escape');
  await expect(list).toHaveCount(0);
  // Enter is a new line again.
  await rules.press('Enter');
  await expect(rules).toHaveValue('session[share=\n');
  // Where a rule can go on in the next line, Enter is a new line while the
  // list shows; Tab still picks.
  await rules.fill('');
  await rules.pressSequentially('drop:or:(');
  await expect(list).toContainText('any of the sites');
  await rules.press('Enter');
  await rules.pressSequentially('a.com,');
  await expect(list).toBeVisible();
  await rules.press('Enter');
  await expect(rules).toHaveValue('drop:or:(\na.com,\n');
  await rules.pressSequentially('n');
  await expect(list).toContainText('not:');
  await rules.press('Tab');
  await expect(rules).toHaveValue('drop:or:(\na.com,\nnot:');
  // A line wider than the box.
  await rules.fill('if:or:(' + 'a-rather-long-name.example.com, '.repeat(9) + 'b.com);then');
  await rules.press('Control+End');
  await rules.pressSequentially(':');
  await expect(list).toContainText('block these sites');
  // Typed on faster than the daemon answers: Enter picks nothing that no
  // longer fits, and Tab still picks what does.
  for (const [first, rest, want] of [['d', 'isney.com', 'disney.com'], ['drop:or:(n', 'etflix.com,', 'drop:or:(netflix.com,'], ['drop:', 'or:(', 'drop:or:(']]) {
    await rules.fill('');
    await rules.pressSequentially(first);
    await expect(list).toBeVisible();
    await rules.pressSequentially(rest, { delay: 60 });
    await rules.press('Enter');
    await expect(rules).toHaveValue(want + '\n');
  }
  // A correction brings the list back; a selection is what Enter replaces.
  await rules.fill('');
  await rules.pressSequentially('drop:');
  await expect(list).toContainText('or:(');
  await rules.press('Backspace');
  await expect(list).toContainText('drop[blockDNS=true]:');
  await rules.press('Control+a');
  await rules.press('Enter');
  await expect(rules).toHaveValue('\n');
  await rules.fill('');
  await rules.pressSequentially('d');
  await expect(list).toBeVisible();
  await rules.pressSequentially('rop[b');
  await rules.press('Tab');
  await expect(rules).toHaveValue('drop[blockDNS=true]:');
  expect(problems).toEqual([]);
});

test('Tunnels shows router clients and saved tunnels', async ({ page }) => {
  await open(page);
  await go(page, 'Tunnels');
  const body = page.locator('#snake');
  await expect(body).toContainText('Router VPN clients');
  await expect(body).toContainText('Saved tunnels');
  await expect(body).toContainText('WireGuard (1 of 20)');
  await expect(body).toContainText('OpenVPN (1 of 20)');
  await expect(page.getByRole('button', { name: 'Restart saved tunnels' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Restart', exact: true })).toHaveCount(1); // ovx1: a policy uses it; wgx1 is stopped
  await body.getByText('Always start saved tunnels').click();
  await expect(page.getByRole('button', { name: 'Restart', exact: true })).toHaveCount(3); // wgx1 and the snakey tunnel too
  await expect(body).toContainText('kept running: no enabled policy uses it');
  // Names are in text inputs (set as .value, so not matchable by attribute).
  const names = await body.locator('input[type="text"]').evaluateAll((els) => els.map((e) => e.value));
  expect(names).toEqual(expect.arrayContaining(['Tokyo', 'Paris']));
});

test('Tunnels has snakey tunnels and the snakey server', async ({ page }) => {
  await open(page);
  await go(page, 'Tunnels');
  const body = page.locator('#snake');
  await expect(body).toContainText('Snakey (1 of 4)');
  // A saved tunnel shows where it connects to and the router's pin, not
  // the configuration with the private key.
  await expect(body).toContainText('office.example.net:4443');
  const pin = (await body.locator('[data-snakey-pin="skx1"]').textContent()).trim();
  expect(pin.length).toBeGreaterThan(20);
  await expect(page.getByLabel('Snakey configuration of skx1')).toBeHidden();
  // The server offers Mamba and Viper: the router shows its Mamba key
  // too, and the protocol can be chosen.
  const mk = (await body.locator('[data-snakey-mamba="skx1"]').textContent()).trim();
  expect(mk).toMatch(/^[A-Za-z0-9+/]{43}=$/);
  // One device code carries both, for the server's owner to paste.
  const code = (await body.locator('[data-snakey-code="skx1"]').textContent()).trim();
  expect(code).toMatch(/^snakey-device:[A-Za-z0-9_-]+$/);
  const decoded = JSON.parse(Buffer.from(code.slice('snakey-device:'.length), 'base64url').toString());
  expect(decoded).toMatchObject({ v: 1, pin, mamba_key: mk });
  const proto = page.getByLabel('Protocol of skx1');
  await expect(proto).toHaveAttribute('data-value', 'auto');
  expect(await labels(proto)).toEqual(['Automatic: Mamba, then Viper', 'Mamba only', 'Viper only']);
  // A single protocol shows its icon; Automatic has none.
  await expect(proto.locator('.proto-ic')).toHaveCount(0);
  await choose(proto, 'quic');
  await expect(page.getByLabel('Protocol of skx1')).toHaveAttribute('data-value', 'quic');
  await expect(page.getByLabel('Protocol of skx1').locator('.proto-ic svg path')).toHaveCount(1);
  await expect(page.getByLabel('Snakey configuration of skx1')).toHaveValue(/"transports": \[\s*"quic"\s*\]/);
  await page.getByRole('button', { name: 'Discard' }).click();
  // A saved list of several protocols (a tunnel from before the server
  // offered one more) is shown as a saved order, not as Automatic, and
  // choosing Automatic removes the list.
  await expect(page.getByLabel('Protocol of skx1')).toHaveAttribute('data-value', 'auto');
  await page.getByLabel('Snakey configuration of skx1').evaluate((ta) => {
    const c = JSON.parse(ta.value);
    c.transports = ['quic', 'mamba'];
    ta.value = JSON.stringify(c);
    ta.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.getByLabel('UDP offload of skx1').click(); // draws the card again
  await expect(page.getByLabel('Protocol of skx1')).toHaveAttribute('data-value', 'custom');
  expect(await labels(page.getByLabel('Protocol of skx1'))).toEqual(['Automatic: Mamba, then Viper', 'Saved order: Viper, then Mamba', 'Mamba only', 'Viper only']);
  await choose(page.getByLabel('Protocol of skx1'), 'auto');
  await expect(page.getByLabel('Protocol of skx1')).toHaveAttribute('data-value', 'auto');
  await expect(page.getByLabel('Snakey configuration of skx1')).not.toHaveValue(/"transports"/);
  await page.getByRole('button', { name: 'Discard' }).click();
  // Krait, from a server without an open port: in its place in the order,
  // with its icon, and UDP offload covers it too.
  await expect(page.getByLabel('Snakey configuration of skx1')).toHaveValue(/"transports"/); // discarded
  await page.getByLabel('Snakey configuration of skx1').evaluate((ta) => {
    const c = JSON.parse(ta.value);
    c.krait = { meet: 'https://meet.example.net', room: 'ab'.repeat(32) };
    delete c.transports;
    ta.value = JSON.stringify(c);
    ta.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.getByLabel('UDP offload of skx1').click();
  await expect(page.getByLabel('Snakey configuration of skx1')).toHaveValue(/("no_offload": true[^]*){2}/);
  expect(await labels(page.getByLabel('Protocol of skx1'))).toEqual(['Automatic: Mamba, then Krait, then Viper', 'Mamba only', 'Krait only', 'Viper only']);
  await choose(page.getByLabel('Protocol of skx1'), 'krait');
  await expect(page.getByLabel('Protocol of skx1').locator('.proto-ic svg path')).not.toHaveCount(0);
  await page.getByRole('button', { name: 'Discard' }).click();
  await expect(page.getByLabel('Snakey configuration of skx1')).not.toHaveValue(/"krait"/);
  // UDP offload is on by default; turning it off writes no_offload.
  await expect(page.getByLabel('UDP offload of skx1')).toBeChecked();
  await page.getByLabel('UDP offload of skx1').click();
  await expect(page.getByLabel('UDP offload of skx1')).not.toBeChecked();
  await expect(page.getByLabel('Snakey configuration of skx1')).toHaveValue(/"no_offload": true/);
  await page.getByRole('button', { name: 'Discard' }).click();

  // The server: its settings, the device, and the invite for devices.
  await go(page, 'Snakey server');
  const card = body.locator('[data-snakey-server]');
  await expect(card).toContainText('Run the Snakey server');
  await expect(page.getByLabel('Name of this router')).toHaveValue('home.example.net');
  await expect(card.locator('table')).toContainText('phone');
  await expect(card.locator('table')).toContainText('10.99.0.2');
  await expect(card.locator('table')).toContainText('not connected');
  // Each protocol row has its icon, drawn in the text colour.
  await expect(card.locator('.proto-ic')).toHaveCount(4);
  const fill = await card.locator('.proto-ic path').first().evaluate((p) => [getComputedStyle(p).fill, getComputedStyle(p.closest('.proto-ic')).color]);
  expect(fill[0]).toBe(fill[1]);
  // Its protocols: Mamba (on its own port) and Viper; Boa is off.
  await expect(page.getByLabel('Offer Mamba')).toBeChecked();
  await expect(page.getByLabel('Offer Viper')).toBeChecked();
  await expect(page.getByLabel('Offer Boa')).not.toBeChecked();
  await expect(page.getByRole('spinbutton', { name: 'Mamba port' })).toHaveValue('7443');
  await expect(page.getByLabel('Mamba UDP offload')).toBeChecked();
  await expect(page.getByLabel('Offer Cobra')).not.toBeChecked();
  await expect(page.getByLabel('Encrypted traffic passthrough')).not.toBeChecked();
  await expect(page.getByLabel('Mamba key of phone')).toHaveValue(/^[A-Za-z0-9+/]{43}=$/);
  await expect(page.getByLabel('New device Mamba key')).toBeVisible();
  await page.getByRole('button', { name: 'Show the invite' }).click();
  await expect(page.getByLabel('Invite', { exact: true })).toHaveValue(/^snakey-invite:[A-Za-z0-9_-]{100,}$/);
  await expect(card).toContainText('For home.example.net');

  // A new tunnel asks for an invite; a new device is added to the list.
  await go(page, 'Tunnels');
  await page.getByRole('button', { name: '+ Add Snakey tunnel' }).click();
  await expect(body).toContainText('Snakey (2 of 4)');
  await expect(page.getByLabel('Snakey configuration of skx2')).toBeVisible();
  await expect(body).toContainText('paste the server\'s invite line');
  await expect(body).toContainText('Pair with a server (icons)');
  await go(page, 'Snakey server');
  await page.getByLabel('New device name').fill('laptop');
  await page.getByLabel('New device pin').fill('not-checked-until-saved');
  await page.getByRole('button', { name: '+ Add device' }).click();
  await expect(card.locator('table')).toContainText('laptop');
  await expect(card.locator('table')).toContainText('assigned on save');
  // A device code fills in the pin and the Mamba key in one paste.
  await page.getByLabel('New device name').fill('office');
  await page.getByLabel('New device pin').fill(code);
  await page.getByRole('button', { name: '+ Add device' }).click();
  await expect(card.locator('table')).toContainText(pin);
  await expect(page.getByLabel('Mamba key of office')).toHaveValue(mk);
  // A name the router would refuse on save is written in what it takes.
  await page.getByLabel('New device name').fill("Ann's tablet");
  await page.getByLabel('New device pin').fill('not-checked-until-saved');
  await page.getByRole('button', { name: '+ Add device' }).click();
  await expect(page.locator('#snake .toast', { hasText: 'Added as Anns tablet' })).toContainText('has no Mamba key');
  await expect(card.locator('table')).toContainText('Anns tablet');
  for (const [given, want] of [['我的手机', 'device'], ['我的平板', 'device-2']]) {
    await page.getByLabel('New device name').fill(given);
    await page.getByLabel('New device pin').fill('not-checked-until-saved');
    await page.getByRole('button', { name: '+ Add device' }).click();
    await expect(card.locator('table').getByRole('cell', { name: want, exact: true })).toBeVisible();
  }
  // Passes are off by default and can be ticked per device.
  await expect(page.getByLabel('Let phone hand out passes')).not.toBeChecked();
  await page.getByLabel('Let phone hand out passes').check();
  await expect(page.getByLabel('Let phone hand out passes')).toBeChecked();
  // A pin alone on a Mamba server: added, with a warning.
  await page.getByLabel('New device name').fill('nomamba');
  await page.getByLabel('New device pin').fill(pin);
  await page.getByRole('button', { name: '+ Add device' }).click();
  await expect(page.locator('#snake .toast', { hasText: 'nomamba has no Mamba key' })).toContainText('Mamba and Cobra refuse it');
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
  // With unsaved changes the invite is not shown: it could be out of date.
  await page.getByRole('button', { name: 'Show the invite' }).click();
  await expect(page.locator('#snake .toast', { hasText: 'Save or discard' })).toBeVisible();

  await page.getByRole('button', { name: 'Discard' }).click();

  // Devices use the router's DNS unless another choice is made.
  const dns = page.getByLabel('DNS for devices');
  await expect(dns).toHaveAttribute('data-value', 'router');
  expect(await labels(dns)).toEqual(['Use router DNS', 'Other DNS servers', 'None: devices keep their own']);
  await expect(page.getByLabel('DNS servers')).toHaveCount(0);
  await choose(dns, 'custom');
  await expect(page.getByLabel('DNS servers')).toBeVisible();
  await page.getByRole('button', { name: 'Discard' }).click();

  // A new invite: asked first, saying what happens to joined devices.
  await page.getByRole('button', { name: 'Show the invite' }).click();
  const before = await page.getByLabel('Invite', { exact: true }).inputValue();
  await page.getByRole('button', { name: 'Regenerate the invite' }).click();
  const dlg = page.getByRole('alertdialog');
  await expect(dlg).toContainText('stops connecting until you set it up again with the new invite');
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Regenerate the invite' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Regenerate' }).click();
  await expect(card).toContainText('A new invite is made when you save.');
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Show the invite' }).click();
  await expect(page.getByLabel('Invite', { exact: true })).toHaveValue(/^snakey-invite:[A-Za-z0-9_-]{100,}$/);
  expect(await page.getByLabel('Invite', { exact: true }).inputValue()).not.toBe(before);
  await expect(card.locator('table')).toContainText('phone');

  // The saved tunnel can be picked in a policy.
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit' }).first().click();
  expect(await labels(page.getByLabel('Tunnel to add'))).toContain('skx1 (Office)');
});

test('Rule lists shows the empty state', async ({ page }) => {
  await open(page);
  await go(page, 'Rule lists');
  await expect(page.locator('#snake')).toContainText('No rule lists yet.');
  await expect(page.getByRole('button', { name: '+ New list' })).toBeVisible();
});

test('Devices & groups shows groups and LAN clients', async ({ page }) => {
  await open(page);
  await go(page, 'Devices & groups');
  const body = page.locator('#snake');
  await expect(body).toContainText('Groups');
  await expect(body).toContainText('LAN clients');
  for (const d of ['Living-room TV', 'Pixel 8', 'iPad (kids)', 'Phone abroad']) await expect(body).toContainText(d);
});

test('A policy without any device left is turned off with its last group', async ({ page }) => {
  let bare = true, empty = true;
  await page.route('**/api/settings', async (route) => {
    if (route.request().method() === 'PUT') return route.fulfill({ json: {} });
    const answer = await route.fetch();
    const c = await answer.json();
    c.policies[0].apps = ['group:kids'];
    c.policies[1].apps = ['group:kids', 'device:aa:bb:cc:00:00:02'];
    c.policies[0].enabled = c.policies[1].enabled = true;
    if (bare) Object.assign(c.policies[0], { domains: ['# none'], lists: ['bare'], asns: [], cidrs: [] });
    if (bare) c.policies[0].platform.client_tag = 0;
    if (bare) c.rule_lists = [...(c.rule_lists || []), { name: 'bare', domains: ['# none'], asns: [], cidrs: [] }];
    if (empty) c.network.groups.find((g) => g.name === 'kids').devices = [];
    return route.fulfill({ response: answer, json: c });
  });
  await page.route('**/api/status', async (route) => {
    const answer = await route.fetch();
    const s = await answer.json();
    Object.assign(s.policies[0], { enabled: false, for_nobody: true });
    return route.fulfill({ response: answer, json: s });
  });
  await open(page);
  await expect(page.locator('#snake tr', { has: page.locator('b', { hasText: 'Netflix US' }) }).locator('.badge').first()).toHaveText('no devices');
  await go(page, 'Policies');
  await expect(page.locator('#snake table.stack tr', { hasText: 'no devices' })).toHaveCount(1);
  // One without rules would have nothing left: the router refuses that.
  await go(page, 'Devices & groups');
  await page.getByRole('button', { name: 'Delete group' }).last().click();
  await expect(page.locator('#snake')).toContainText('only for this group: Netflix US.');
  await expect(page.getByRole('alertdialog')).toHaveCount(0);
  bare = empty = false;
  await page.reload();
  await go(page, 'Policies');
  await expect(page.locator('#snake table.stack')).not.toContainText('no devices');
  await go(page, 'Devices & groups');
  await page.getByRole('button', { name: 'Delete group' }).last().click();
  const dlg = page.getByRole('alertdialog');
  await expect(dlg).toContainText('no device is left in them: Netflix US.');
  await dlg.getByRole('button', { name: 'Delete' }).click();
  const put = page.waitForRequest((q) => q.method() === 'PUT' && q.url().endsWith('/api/settings'));
  await page.getByRole('button', { name: 'Save & apply' }).click();
  const sent = (await put).postDataJSON();
  const [first, second] = (sent.settings || sent).policies;
  expect([first.enabled, first.apps]).toEqual([false, []]);
  expect([second.enabled, second.apps]).toEqual([true, ['device:aa:bb:cc:00:00:02']]);
});

test('Learnings loads the learned server groups', async ({ page }) => {
  await open(page);
  await go(page, 'Learnings');
  const body = page.locator('#snake');
  await expect(body).toContainText('STUN/TURN server groups');
  // Group names are in text fields (set as .value, so not in the page's text).
  await expect.poll(() => body.locator('[data-group] input[type=text]').evaluateAll((els) => els.map((e) => e.value))).toEqual(expect.arrayContaining(['Google STUN (shared)', 'Old relay (disabled)']));
});

test('Diagnostics offers domain and DNS tests', async ({ page }) => {
  await open(page);
  await go(page, 'Diagnostics');
  const body = page.locator('#snake');
  await expect(body).toContainText('Test a domain');
  await expect(body).toContainText('DNS lookup');
  await expect(body).toContainText('Generated firewall rules');
  expect(await labels(page.getByLabel('Path'))).toContain('Tunnel wgc1 (US)');
});

test('Diagnostics tests an IP address and tries connecting', async ({ page }) => {
  await open(page);
  await go(page, 'Diagnostics');
  const card = page.locator('#route-test');
  await expect(card).toContainText('Test a domain or IP address');
  await expect(card.getByRole('spinbutton', { name: 'Port' })).toHaveValue('443');
  await card.getByLabel('Domain or IP address').fill('54.155.178.5');
  await card.getByRole('button', { name: 'Test', exact: true }).click();
  const res = card.locator('[data-test-result]');
  await expect(res).toContainText('IP address');
  await expect(res).toContainText('Netflix US');
  await expect(res).not.toContainText('CNAME chain');
  // One connection attempt for the address, over the policy's tunnel.
  const rows = card.locator('[data-probes] tr');
  await expect(rows).toHaveCount(2, { timeout: 10000 });
  await expect(rows.nth(1)).toContainText('54.155.178.5');
  await expect(rows.nth(1)).toContainText('Tunnel wgc1');
  // Without the tick box no connection is tried.
  await card.getByLabel('Try connecting from the router').uncheck();
  await card.getByRole('button', { name: 'Test', exact: true }).click();
  await expect(card.locator('[data-probes]')).toHaveCount(0);
  await expect(res).toContainText('Netflix US');
});

test('Settings shows health options and the update from the fake releases', async ({ page }) => {
  await open(page);
  await go(page, 'Settings');
  const body = page.locator('#snake');
  // General comes first: closed groups, each with a summary of its values.
  const health = body.locator('details[data-group=set-health]');
  await expect(health.locator('summary')).toContainText('Health & failover');
  await expect(health.locator('summary')).toContainText('check every');
  await expect(health.getByText('Health check interval (s)')).toBeHidden();
  await health.locator('summary').click();
  await expect(health.getByText('Health check interval (s)')).toBeVisible();
  // A long explanation shows its first sentence until asked for the rest.
  const help = health.locator('div.muted', { hasText: 'The primary must be healthy this long' });
  await expect(help).not.toContainText('Automatic selection waits');
  await help.getByRole('button', { name: 'more' }).click();
  await expect(help).toContainText('Automatic selection waits');
  // The section is part of the address and survives a reload.
  await section(page, 'updates');
  await expect(page).toHaveURL(/#settings\/updates$/);
  // A reload before the answer would end that request, which counts as failed.
  await expect(body).toContainText('v1.1.0 update available');
  await page.reload();
  await expect(page.locator('#snake .subnav .subtab[data-sub=updates]')).toHaveClass(/\bon\b/);
  await expect(body).not.toContainText('Health & failover');
  await expect(body).toContainText('v1.1.0 update available');
  await expect(page.getByRole('button', { name: 'Install v1.1.0' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Roll back to v0.9.0' })).toBeVisible();
  // The release notice topic starts as the project's ntfy topic.
  await expect(body).toContainText('Release notices (ntfy topic URL)');
  const values = await body.locator('input[type=text]').evaluateAll((els) => els.map((e) => e.value));
  expect(values.some((v) => /^https:\/\/ntfy\.sh\/snake-releases-/.test(v))).toBe(true);
});

test('Settings keeps experimental builds apart and never suggests one', async ({ page }) => {
  await open(page);
  await go(page, 'Settings');
  await section(page, 'updates');
  await page.getByRole('button', { name: 'Install another version…' }).click();
  const sel = page.locator('#rel-pick');
  await expect(sel).toBeVisible();
  // A release is preselected although two experimental builds are newer.
  await expect(sel).toHaveAttribute('data-value', 'v1.1.0');
  const groups = await choices(sel);
  expect(groups).toEqual(['Releases: v1.1.0 v1.0.0 v0.9.0 v0.8.0-rc1 v0.7.0', 'Experimental builds (installed by hand only): v1.1.1-exp.2 v1.1.1-exp.1']);
  // The offered update is the release, not the newer experimental build.
  await expect(page.getByRole('button', { name: 'Install v1.1.0', exact: true }).first()).toBeVisible();
  await choose(sel, 'v1.1.1-exp.2');
  await expect(page.getByRole('button', { name: 'Install experimental v1.1.1-exp.2' })).toBeVisible();
});

test('Settings shows where the apps\' engine decides otherwise', async ({ page }) => {
  await page.route('**/api/experiments', async (route) => {
    const r = await route.fetch();
    const j = await r.json();
    const now = new Date().toISOString();
    j.compare = { since: now, same: 40, differ: 2, no_name: 3, sessions: 0, calls: 0, apps: 0, ech: 0, skipped: 0, diffs: [
      { site: 'cdn.example.com', router: 'Streaming', core: '', shared: true, count: 1, last: now },
      { site: 'ads.example.com', router: '', core: 'Streaming', core_drop: true, rule: 'drop:ads.example.com', count: 1, last: now }] };
    j.decide = { since: now, routed: 12, left: 30 };
    await route.fulfill({ response: r, json: j });
  });
  await open(page);
  await go(page, 'Settings');
  await section(page, 'experiments');
  await expect(page.locator('[data-flag=decide] #decide')).toContainText('12 of 42');
  const flag = page.locator('[data-flag=compare]');
  await expect(flag.getByRole('checkbox')).toHaveCount(1); // the whole router or nothing
  const box = flag.locator('#compare');
  await expect(box).toContainText('Both agree: 40 of 42');
  await expect(box.getByRole('row', { name: /ads\.example\.com/ })).toContainText('blocked by Streaming');
  await expect(box.getByRole('row', { name: /cdn\.example\.com/ })).toContainText('another name');
  await expect(box.locator('details')).toContainText("the device's lookup was not seen");
});

test('Settings pairs a device that manages the router, and removes it', async ({ page }) => {
  const now = new Date().toISOString(), icons = [0, 1, 2, 3, 4].map((i) => ({ n: i, name: 'Icon' + i, color: i, svg: '<svg viewBox="0 0 32 32"></svg>' }));
  const manage = { on: true, port: 7446, controllers: [], status: { on: true, running: true } };
  let wait = null, rest = null;
  await page.route('**/api/experiments', async (route) => {
    rest = rest || await (await route.fetch()).json();
    await route.fulfill({ json: { ...rest, manage } });
  });
  await page.route('**/api/manage/pair', (route) => {
    wait = { id: 'w1', state: 'waiting', enter: icons, addresses: ['192.168.50.1:7445'], nearby: true, until: Date.now() + 600000,
      qr: '<svg viewBox="0 0 8 8"></svg>' };
    return route.fulfill({ json: wait });
  });
  await page.route('**/api/manage/pair/*', (route) => route.fulfill({ json: wait }));
  await page.route('**/api/manage/devices/*', (route) => {
    expect(decodeURIComponent(route.request().url())).toContain("/devices/Ann's Phone");
    manage.controllers = [];
    return route.fulfill({ json: { ok: true } });
  });
  await open(page);
  await go(page, 'Settings');
  await section(page, 'experiments');
  const box = page.locator('[data-flag=manage] #manage');
  await expect(box).toContainText('None yet.');
  await box.getByRole('button', { name: 'Pair a device' }).click();
  await expect(box.getByRole('img', { name: /^Icons: Icon0, Icon1/ })).toBeVisible();
  await expect(box).toContainText('192.168.50.1:7445');
  await expect(box.getByRole('button', { name: 'Pair a device' })).toHaveCount(0);
  manage.controllers = [{ name: "Ann's Phone", pin: 'x', added: now }];
  wait = { id: 'w1', state: 'done', device: "Ann's Phone", nearby: true };
  await expect(box).toContainText("Paired: Ann's Phone can manage this router now.");
  await box.getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'OK' }).click();
  await expect(box).toContainText('None yet.');
  await expect(box).not.toContainText('Paired:');
});

test('Settings shows what devices sync through the router, and pairs one', async ({ page }) => {
  const now = new Date().toISOString();
  const sync = { on: true, port: 7447, devices: [{ name: 'PC', pin: 'x', added: now }], status: { on: true, running: true },
    doc: { tag: 't2', at: now, by: 'PC', size: 2048 }, copies: [{ tag: 't1', at: now, by: 'Phone', size: 1024 }], link: 'MacBook' };
  let rest = null, back = '', wait = null;
  await page.route('**/api/experiments', async (route) => {
    rest = rest || await (await route.fetch()).json();
    await route.fulfill({ json: { ...rest, flags: [{ name: 'sync', title: 'Sync', description: 'd', risk: 'r', router_only: true }], sync } });
  });
  await page.route('**/api/sync/restore', (route) => { back = route.request().postDataJSON().tag; sync.copies = []; return route.fulfill({ json: { ok: true } }); });
  await page.route('**/api/sync/clear', (route) => { sync.doc = {}; return route.fulfill({ json: { ok: true } }); });
  await page.route('**/api/sync/pair', (route) => { wait = { id: 'w1', state: 'waiting', addresses: [], until: Date.now() + 600000 }; return route.fulfill({ json: wait }); });
  await page.route('**/api/sync/pair/*', (route) => route.fulfill({ json: wait }));
  await open(page);
  await go(page, 'Settings');
  await section(page, 'experiments');
  const box = page.locator('[data-flag=sync] #sync');
  await expect(box).toContainText('the version of PC');
  await expect(box).toContainText('MacBook keeps these devices and iCloud the same.');
  await box.getByRole('button', { name: 'Put back' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'OK' }).click();
  await expect(box.getByRole('button', { name: 'Put back' })).toHaveCount(0);
  expect(back).toBe('t1');
  await box.getByRole('button', { name: 'Begin anew' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'OK' }).click();
  await expect(box).not.toContainText('the version of PC');
  await box.getByRole('button', { name: 'Pair a device' }).click();
  await expect(box).toContainText('Settings, Sync');
  wait = { id: 'w1', state: 'done', device: 'Tablet' };
  await expect(box).toContainText('Paired: Tablet can sync through this router now.');
});

test('Settings shows the experiments, their scopes and the certificate authority', async ({ page, request }) => {
  await open(page);
  await go(page, 'Settings');
  await section(page, 'experiments');
  let card = page.locator('#experiments');
  await expect(card).toContainText('TLS interception with Encrypted Client Hello upstream');
  await expect(card).toContainText('Risk:');
  const flag = card.locator('[data-flag=mitm]');
  await expect(flag.getByText('off', { exact: true })).toBeVisible();
  await flag.getByLabel('Whole router').check();
  await expect(flag.getByText('on', { exact: true })).toBeVisible();
  // Its settings have pages of their own, a click away.
  await card.locator('#exp-to-mitm').getByRole('button', { name: 'Interception', exact: true }).click();
  await expect(page.locator('#snake .subtab[data-sub=overview]')).toHaveClass(/\bon\b/);
  card = page.locator('#snake .subbody');
  await expect(card.locator('#mitm-overview')).toContainText('the whole router');
  await section(page, 'sites');
  await expect(card.locator('#mitm-lists')).toContainText('No policy');
  await expect(card.locator('#mitm-relay')).toBeChecked();
  await expect(card.locator('#mitm-ech')).toBeChecked();
  await expect(card.locator('#mitm-ech-only')).toHaveCount(0);
  // Dropping what refuses the certificate is a choice, off by default.
  await expect(card.locator('#mitm-block-refused')).not.toBeChecked();
  await card.locator('#mitm-block-refused').check();
  await section(page, 'overview');
  await section(page, 'sites');
  await expect(card.locator('#mitm-block-refused')).toBeChecked();
  await section(page, 'networks');
  // The scope can be changed here as well.
  await expect(card.locator('#mitm-scope [data-flag=mitm]').getByLabel('Whole router')).toBeChecked();
  await expect(card.locator('#mitm-fp')).toHaveText(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  await expect(card).toContainText('Certificate Trust Settings');
  // The certificate downloads need no token (a phone's browser has none);
  // everything else about the experiment does.
  const crt = await request.get('/mitm/ca.crt');
  expect(crt.status()).toBe(200);
  expect(await crt.text()).toContain('BEGIN CERTIFICATE');
  expect((await request.get('/mitm/ca.mobileconfig')).status()).toBe(200);
  expect((await request.get('/mitm/ca.key')).status()).toBe(404);
  expect((await request.get('/api/experiments')).status()).toBe(401);
  expect((await request.post('/api/mitm/regenerate')).status()).toBe(401);
  await go(page, 'Live viewer');
  // The live viewer: watching connects, shows the waiting state, and needs the token.
  const liveCard = card.locator('#live');
  await expect(liveCard).toContainText('Live viewer');
  await liveCard.locator('#live-toggle').click();
  await expect(liveCard.locator('#live-toggle')).toHaveText('Stop watching');
  await expect(liveCard.locator('#live-rows')).toContainText('Waiting for intercepted requests');
  await liveCard.locator('#live-toggle').click();
  await expect(liveCard.locator('#live-toggle')).toHaveText('Watch');
  // A long address stays on one line in its row; opening the row shows it whole.
  const long = '/watch/' + 'segment/'.repeat(40) + '?q=' + 'x'.repeat(300);
  await page.evaluate((path) => {
    window.dispatchEvent(new CustomEvent('snake-live-test', { detail: { id: 1, time: new Date().toISOString(), client: '192.168.1.20', host: 'a-very-long-subdomain-name.of.some.content-delivery.example.com', method: 'GET', path, status: 200, sent: 10, received: 5 * 1024 * 1024, proto: 'h2', done: true, ms: 12 } }));
  }, long);
  const row = liveCard.locator('tr[data-live="1"]');
  await expect(row).toBeVisible();
  // Sizes pick their own unit.
  await expect(row).toContainText('↑10 B');
  await expect(row).toContainText('↓5.0 MB');
  const lineHeights = await row.evaluate((tr) => [...tr.children].map((td) => td.getBoundingClientRect().height));
  expect(Math.max(...lineHeights)).toBeLessThan(40);
  await expect(liveCard.locator('pre')).toHaveCount(0);
  await row.click();
  await expect(liveCard.locator('pre')).toContainText('GET https://a-very-long-subdomain-name.of.some.content-delivery.example.com' + long);
  // A WebSocket: messages come a few at a time, join the earlier ones, and
  // the newest is on top. Where the text is scrolled to stays.
  const began = new Date().toISOString();
  const talk = (messages, more = {}) => page.evaluate((detail) => {
    window.dispatchEvent(new CustomEvent('snake-live-test', { detail }));
  }, { id: 2, time: began, client: '192.168.1.20', host: 'chat.example', method: 'GET', path: '/live', status: 101, sent: 0, received: 0, proto: 'http/1.1', done: false, ms: 0, websocket: true, msgs_sent: 1, msgs_received: 1, messages: messages.map((m) => ({ time: new Date().toISOString(), size: 5, kind: 'text', ...m })), ...more });
  await talk([{ n: 1, sent: true, text: 'hello\n'.repeat(60) }, { n: 2, text: 'to you', edited: true }]);
  await liveCard.locator('tr[data-live="2"]').click();
  const said = liveCard.locator('pre[data-of="2"]');
  await expect(said).toContainText('Messages: 1 sent, 1 received, 0 blocked');
  await expect(said).toContainText(/changed by a rule\s+to you[^]*hello/);
  await said.evaluate((p) => { p.scrollTop = 200; });
  await talk([{ n: 2, text: 'to you', edited: true }, { n: 3, kind: 'binary', data: 'AP8q', blocked: true }], { msgs_blocked: 1 });
  await expect(said).toContainText(/Blocked · Binary data\s+00 ff 2a[^]*to you[^]*hello/);
  expect((await said.textContent()).split('to you').length).toBe(2);
  expect(await said.evaluate((p) => p.scrollTop)).toBe(200);
  // What is selected stays, and a row is the same one while messages come.
  await said.evaluate((p) => { p.closest('tbody').querySelector('tr').kept = true; getSelection().selectAllChildren(p); });
  await talk([{ n: 4, text: 'later' }], { msgs_blocked: 1 });
  await expect(said).not.toContainText('later');
  await page.evaluate(() => getSelection().removeAllRanges());
  await expect(said).toContainText('later');
  expect(await said.evaluate((p) => p.closest('tbody').querySelector('tr').kept)).toBe(true);
  // An answer that comes bit by bit shows as far as it came.
  const stream = (more) => page.evaluate((detail) => {
    window.dispatchEvent(new CustomEvent('snake-live-test', { detail }));
  }, { id: 3, time: began, client: '192.168.1.20', host: 'ask.example', method: 'POST', path: '/ask', status: 200, sent: 9, received: 9, proto: 'h2', done: false, ms: 0, stream: true, req_headers: ['accept: */*'], ...more });
  await stream({ resp_body: 'data: one' });
  const asks = liveCard.locator('tr[data-live="3"]');
  await expect(asks).toContainText('200, streaming');
  await asks.click();
  const came = liveCard.locator('pre[data-of="3"]');
  await expect(came).toContainText(/h2, streaming[^]*data: one$/);
  await stream({ resp_body: 'data: one\n\ndata: two' });
  await expect(came).toContainText('data: two');
  await stream({ resp_body: 'data: one\n\ndata: two', done: true, ms: 40 });
  await expect(asks).not.toContainText('streaming');
  await expect(came).toContainText('h2, 40 ms');
  await asks.click();
  await stream({ id: 4, time: began });
  // An open one stays when many other requests come, with its messages.
  await page.evaluate(() => {
    for (let id = 1000; id < 1250; id++) window.dispatchEvent(new CustomEvent('snake-live-test', { detail: { id, time: new Date().toISOString(), client: '192.168.1.20', host: 'busy.example', method: 'GET', path: '/', status: 200, proto: 'h2', done: true, ms: 1 } }));
  });
  await expect(liveCard.locator('tr[data-live]')).toHaveCount(200);
  await expect(liveCard.locator('tr[data-live="4"]')).toHaveCount(1);
  await expect(said).toContainText('later');
  // The page holds 8 MB of messages: an open one keeps its own, however many
  // newer ones that have ended take the room.
  await page.evaluate(() => {
    for (let id = 2001; id <= 2009; id++) window.dispatchEvent(new CustomEvent('snake-live-test', { detail: { id, time: new Date().toISOString(), client: '192.168.1.20', host: 'ended.example', method: 'GET', path: '/', status: 101, proto: 'http/1.1', done: true, ms: 1, websocket: true, messages: Array.from({ length: 16 }, (_, i) => ({ n: i + 1, time: new Date().toISOString(), size: 65535, kind: 'text', text: 'x'.repeat(65535) })) } }));
  });
  await talk([{ n: 5, text: 'after them' }], { msgs_blocked: 1 });
  await expect(said).toContainText(/after them[^]*later[^]*to you/);
  const ended = async (id) => { await liveCard.locator('tr[data-live="' + id + '"]').click(); return (await liveCard.locator('pre[data-of="' + id + '"]').textContent()).length; };
  expect(await ended(2009)).toBeGreaterThan(1e6);
  expect(await ended(2001)).toBeLessThan(1000);
  await talk([], { done: true, msgs_blocked: 1 });
  await expect(said).toContainText('00 ff 2a');
  expect((await request.get('/api/mitm/live')).status()).toBe(401);
  expect((await request.post('/api/mitm/live/content', { data: { on: true } })).status()).toBe(401);
  await go(page, 'Interception');
  await section(page, 'networks');
  // The join page is on unless turned off, and forgetting its devices needs the token.
  await expect(card.locator('#mitm-portal')).toBeChecked();
  expect((await request.post('/api/mitm/portal/forget')).status()).toBe(401);
});

test('requests in the live viewer are paused, changed, sent again and saved', async ({ page }) => {
  const problems = watch(page);
  await open(page);
  await go(page, 'Live viewer');
  const live = page.locator('#live');
  await expect(live.locator('#live-pause')).toContainText('you can pause requests and answers');
  await live.locator('#live-content').click();
  await page.locator('dialog').getByRole('button', { name: 'Show content' }).click();
  await live.locator('#live-toggle').click();
  await live.getByLabel('Sites to pause').fill('example.com, *.example.org');
  await live.getByRole('button', { name: 'Pause', exact: true }).click();
  await expect(live.locator('#live-pause')).toContainText('Requests to example.com');
  // What was typed comes back.
  await live.getByRole('button', { name: 'Stop pausing' }).click();
  await expect(live.getByLabel('Sites to pause')).toHaveValue('example.com, *.example.org');
  await live.getByRole('button', { name: 'Pause', exact: true }).click();

  const event = (more) => page.evaluate((e) => window.dispatchEvent(new CustomEvent('snake-live-test', { detail: e })), {
    id: 7, time: new Date().toISOString(), client: '192.168.1.20', host: 'example.com', method: 'POST', path: '/login', proto: 'h2', req_headers: ['accept: */*'], held: 'waiting', ...more });
  const draft = { method: 'POST', url: 'https://example.com/login', headers: ['accept: */*', 'x-a: 1'], body: '\n1: "Ann"\n', body_format: 'protobuf', from: 7 };
  const calls = [];
  await page.route(/\/api\/mitm\/(live\/7\/|send|har)/, async (route) => {
    const u = new URL(route.request().url());
    if (u.pathname.endsWith('/request')) return route.fulfill({ json: draft });
    if (u.pathname.endsWith('/curl')) return route.fulfill({ json: { text: "curl 'https://example.com/login'", loses: false } });
    if (u.pathname.endsWith('/har')) { calls.push(u.pathname + u.search); return route.fulfill({ json: { log: { version: '1.2', entries: [] } } }); }
    calls.push([u.pathname, route.request().postDataJSON()]);
    return route.fulfill({ json: { id: 8 } });
  });
  await event({});
  await expect(live.locator('#live-pause')).toContainText('1 request waits for you.');
  const row = live.locator('tr[data-live="7"]');
  await expect(row).toContainText('waits for you');
  await row.click();
  await expect(live.getByRole('button', { name: 'Stop it' })).toBeVisible();
  // Other requests arrive: the button stays the same one, with its focus.
  await live.getByRole('button', { name: 'Change and send' }).focus();
  await event({ id: 9, held: '', done: true, status: 200, path: '/other' });
  await expect(live.getByRole('button', { name: 'Change and send' })).toBeFocused();
  if (process.env.SHOTS) await live.screenshot({ path: process.env.SHOTS + '/paused.png' });
  await live.getByRole('button', { name: 'Change and send' }).click();
  const box = page.locator('dialog');
  await expect(box.getByLabel('Address')).toHaveValue('https://example.com/login');
  await expect(box).toContainText('This is Protobuf, written with');
  await box.getByLabel('Headers').fill('accept: */*\n\nx-a: 2');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/edit.png' });
  await box.getByRole('button', { name: 'Send' }).click();
  await expect(live.getByRole('button', { name: 'Stop it' })).toHaveCount(0);
  expect(calls.pop()).toEqual(['/api/mitm/live/7/go', { draft: { ...draft, headers: ['accept: */*', 'x-a: 2'] } }]);
  await event({ held: 'changed', done: true, status: 200, ms: 3 });
  await expect(live.locator('pre')).toContainText('You changed this request before it was sent.');
  await live.getByRole('button', { name: 'Send again' }).click();
  await box.getByRole('button', { name: 'Send' }).click();
  await expect(live).toContainText('It was sent. The answer is at the top of the list.');
  expect(calls.pop()).toEqual(['/api/mitm/send', draft]);
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await live.getByRole('button', { name: 'Copy as cURL' }).click();
  await expect(live).toContainText('Copied. The command can hold passwords');
  await live.getByRole('button', { name: 'Save as HAR' }).click();
  await box.getByText('With cookies and logins').click();
  const file = page.waitForEvent('download');
  await box.getByRole('button', { name: 'Save' }).click();
  expect((await file).suggestedFilename()).toBe('Snake.har');
  expect(calls.pop()).toBe('/api/mitm/har?id=7&logins=1');
  if (process.env.SHOTS) await live.screenshot({ path: process.env.SHOTS + '/done.png' });
  // Answers too: the buttons for the answer come after those for the request.
  await live.getByRole('button', { name: 'Stop pausing' }).click();
  await choose(live.getByLabel('What to pause'), 'both');
  await live.getByRole('button', { name: 'Pause', exact: true }).click();
  await expect(live.locator('#live-pause')).toContainText('and their answers are paused');
  const answer = { status: 200, headers: ['content-type: application/json'], body: '\n1: 20\n', body_state: '', body_format: 'protobuf' };
  await page.route('**/api/mitm/live/7/answer', async (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: answer });
    calls.push(['answer', route.request().postDataJSON()]);
    return route.fulfill({ json: { result: 'sent' } });
  });
  await event({});
  await live.getByRole('button', { name: 'Send as it is' }).click();
  await expect(live.getByRole('button', { name: 'Stop it' })).toHaveCount(0);
  expect(calls.pop()).toEqual(['/api/mitm/live/7/go', { stop: false }]);
  await event({ held: 'sent', held_answer: 'waiting', status: 200 });
  await expect(live.locator('#live-pause')).toContainText('1 answer waits for you.');
  if (process.env.SHOTS) await live.screenshot({ path: process.env.SHOTS + '/answer.png' });
  await live.getByRole('button', { name: 'Change and pass on' }).click();
  await expect(box).toContainText('This is Protobuf, written with');
  await box.getByLabel('Status').fill('abc');
  await box.getByRole('button', { name: 'Pass on' }).click();
  await expect(box).toContainText('The status has to be a number');
  await box.getByLabel('Status').fill('404');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/edit-answer.png' });
  await box.getByRole('button', { name: 'Pass on' }).click();
  await expect(live.getByRole('button', { name: 'Stop it' })).toHaveCount(0);
  expect(calls.pop()).toEqual(['answer', { answer: { ...answer, status: 404 } }]);
  await event({ held: 'sent', held_answer: 'changed', done: true, status: 404, ms: 3 });
  await expect(live.locator('pre')).toContainText('You changed this answer before the app got it.');
  await live.getByRole('button', { name: 'Stop pausing' }).click();
  await live.locator('#live-toggle').click();
  await live.locator('#live-content').click();
  await expect(live.locator('#live-pause')).toContainText('you can pause requests and answers');
  expect(problems).toEqual([]);
});

test('a rule is made from a request, tried on it, and what rules changed is shown', async ({ page }) => {
  const problems = watch(page);
  await open(page);
  await go(page, 'Live viewer');
  const live = page.locator('#live'), box = page.locator('dialog');
  await live.locator('#live-content').click();
  await box.getByRole('button', { name: 'Show content' }).click();
  await live.locator('#live-toggle').click();
  const calls = [];
  let asked = 0;
  await page.route(/\/api\/mitm\/(rule|fake|try|live\/7\/(changes|took))$/, async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/took')) return route.fulfill({ json: { policy: 0, content: 1 } });
    if (path.endsWith('/changes')) {
      asked++;
      return route.fulfill({ json: { changes: [{ of: 'answer', part: 'body', lines: [{ kind: 'skip', n: 3 },
        { kind: 'old', pieces: [{ text: '"ads": ' }, { text: 'true', changed: true }] }, { kind: 'new', pieces: [{ text: '"ads": ' }, { text: 'false', changed: true }] }] }] } });
    }
    const sent = route.request().postDataJSON();
    calls.push([path, sent]);
    if (path.endsWith('/fake')) return route.fulfill({ json: { line: 'fake[status=' + sent.status + ']:example.com/feed' } });
    if (path.endsWith('/try')) return route.fulfill({ json: { opened: true, blocked: 'upload', lines: sent.lines.map((l) => ({ state: /^drop/.test(l) ? 'matched' : 'other', count: 1 })), content: [] } });
    if (sent.make.do === 'fake') return route.fulfill({ json: { fake: { site: 'example.com/feed', status: 200, type: 'text/plain', headers: [], body: 'a\r\nb' } } });
    if (sent.make.do === 'change') return route.fulfill({ json: { line: 'replace:example.com/feed;text:' + sent.make.find + ';to:' + sent.make.to } });
    return route.fulfill({ json: { line: 'drop:example.com/feed' } });
  });
  const event = (more) => page.evaluate((e) => window.dispatchEvent(new CustomEvent('snake-live-test', { detail: e })), {
    id: 7, time: new Date().toISOString(), client: '192.168.1.20', host: 'example.com', method: 'GET', path: '/feed', proto: 'h2',
    req_headers: ['accept: */*'], status: 200, done: true, ms: 3, compares: true, ...more });
  await event({});
  await live.locator('tr[data-live="7"]').click();
  await expect(live.locator('.xt-gone')).toContainText('"ads": true');
  await expect(live.locator('.xt-new .tr-mark')).toHaveText('false');
  await expect(live).toContainText('3 lines are the same');
  // A message of a WebSocket changes nothing about them.
  await event({ ms: 4 });
  await expect(live.locator('pre')).toContainText('h2, 4 ms');
  expect(asked).toBe(1);
  if (process.env.SHOTS) await live.screenshot({ path: process.env.SHOTS + '/changes.png' });
  // A body in the colours of its type; the text is as it came.
  await event({ ms: 5, resp_headers: ['Content-Type: application/json'], resp_body: '{"a<b>": [1, "é😀", true]}' });
  await expect(live.locator('pre .c-key')).toHaveText('"a<b>"');
  await expect(live.locator('pre .c-string')).toHaveText('"é😀"');
  await expect(live.locator('pre')).toContainText('{"a<b>": [1, "é😀", true]}');
  await event({ ms: 4 });
  await expect(live.locator('pre .c-key')).toHaveCount(0);

  // Saved at once, before anything was tried: still in the list that counts.
  await live.getByRole('button', { name: 'New rule' }).click();
  await box.getByRole('button', { name: 'Save' }).click();
  await expect(live).toContainText('The rule is in the list for no policy.');
  await page.getByRole('button', { name: 'Discard' }).click();
  await live.getByRole('button', { name: 'New rule' }).click();
  await expect(box.locator('[data-rule]')).toHaveText('drop:example.com/feed');
  await expect(box).toContainText('The request would be blocked.');
  await expect(box.getByLabel('Text to look for')).toBeHidden();
  await expect(box.getByLabel('Status', { exact: true })).toBeHidden();
  // The router said which policy took it, and whose content rules act on it.
  await expect(box).toContainText('apply to this request, so they are tested with it.');
  await expect(box.getByText('Another policy, or none, took the connection')).toBeHidden();
  await choose(box.getByLabel('Save in'), '1');
  await expect(box.getByLabel('Save in')).toBeFocused();
  await expect(box.getByText('Another policy, or none, took the connection')).toBeVisible();
  await choose(box.getByLabel('Save in'), '0');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/rule-block.png' });
  await choose(box.getByLabel('What it does'), 'change');
  await box.getByRole('button', { name: 'Save' }).click();
  await expect(box).toContainText('Fill in what the rule is to change.');
  await box.getByLabel('Text to look for').fill('true');
  await box.getByLabel('Replace with').fill('false');
  await expect(box.locator('[data-rule]')).toHaveText('replace:example.com/feed;text:true;to:false');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/rule-change.png' });
  await choose(box.getByLabel('What it does'), 'fake');
  await expect(box.getByLabel('Body', { exact: true })).toHaveValue('a\nb');
  await box.getByLabel('Status', { exact: true }).fill('x');
  await expect(box).toContainText('The status has to be a number');
  await box.getByLabel('Status', { exact: true }).fill('404');
  await expect(box.locator('[data-rule]')).toHaveText('fake[status=404]:example.com/feed');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/rule-fake.png', fullPage: true });
  // What was not typed goes back as it came, line ends included.
  expect(calls.filter((c) => c[0].endsWith('/fake')).pop()[1]).toMatchObject({ status: 404, body: 'a\r\nb' });
  await choose(box.getByLabel('What it does'), 'block');
  await box.getByRole('button', { name: 'Save' }).click();
  await expect(live).toContainText('The rule is in the list for no policy. It counts when you press "Save & apply".');

  // The list with the new rule is tried on the request that was kept.
  await go(page, 'Interception');
  await section(page, 'sites');
  await page.locator('#mitm-lists tr', { hasText: 'No policy' }).getByRole('button', { name: 'Edit' }).click();
  await page.locator('#mitm-rest').getByRole('button', { name: 'Test on a request' }).click();
  await expect(box).toContainText('drop:example.com/feed');
  await expect(box).toContainText('Matches');
  expect(calls.pop()[1].lines).toContain('drop:example.com/feed');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/try.png' });
  await box.getByRole('button', { name: 'Done' }).click();
  expect(problems).toEqual([]);
});

test('A network of the interception experiment can require the certificate', async ({ page }) => {
  // The harness router has no extra networks: add one to what the API reports.
  await page.route('**/api/experiments', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.networks = [{ name: 'Guest', ifname: 'br53', subnet: '192.168.53.0/24' }];
    await route.fulfill({ response: res, json: body });
  });
  await open(page);
  await go(page, 'Interception');
  await section(page, 'networks');
  const card = page.locator('#snake .subbody');
  const flag = card.locator('#mitm-scope [data-flag=mitm]');
  // Nothing to require before a network is in the experiment.
  await expect(card.locator('#mitm-strict')).toHaveCount(0);
  await flag.getByLabel(/Guest \(br53/).check();
  const strict = card.locator('#mitm-strict input[data-strict=br53]');
  await expect(strict).not.toBeChecked();
  await strict.check();
  await expect(card).toContainText('no internet access until its browser has passed the check');
  // Without the sign-in window nothing can be required.
  await card.locator('#mitm-portal').uncheck();
  await expect(strict).toBeDisabled();
  await expect(strict).not.toBeChecked();
  await card.locator('#mitm-portal').check();
  await strict.check();
  // Leaving the experiment drops the requirement with it.
  await flag.getByLabel(/Guest \(br53/).uncheck();
  await expect(card.locator('#mitm-strict')).toHaveCount(0);
  await flag.getByLabel(/Guest \(br53/).check();
  await expect(strict).not.toBeChecked();
});

test('Interception has a helper device with its Docker command and a speed test', async ({ page }) => {
  let state = 'none';
  await page.route('**/api/experiments', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (state === 'alive') {
      body.helper = { configured: true, addr: '192.168.50.9', port: 5350, networks: ['br53'], skipped: ['br0'], alive: true, since: new Date().toISOString(), router_api: '192.168.50.1:8444',
        health: { version: body.version, arch: 'linux/arm64', cpus: 4, ready: true, conns: 12, active: 2, no_name: 1, mitm: { intercepted: 9 } } };
    }
    await route.fulfill({ response: res, json: body });
  });
  await page.route('**/api/mitm/helper/test', async (route) => {
    await route.fulfill({ json: { helper: { configured: true, addr: '192.168.50.9', port: 5350, networks: ['br53'], alive: true, router_mbps: 40, link_mbps: 120, router_api: '192.168.50.1:8444',
      health: { version: 'v1', arch: 'linux/arm64', cpus: 4, ready: true, bench_mbps: 90 } } } });
  });
  await open(page);
  await go(page, 'Interception');
  await section(page, 'helper');
  const card = page.locator('#snake .subbody');
  await expect(card.locator('#mitm-helper')).toContainText('not in use');
  await expect(card.locator('#helper-speed')).toContainText('crosses the air twice');
  // No command before there is anything to put into it.
  await expect(card.locator('#helper-run')).toHaveCount(0);
  await card.locator('#helper-addr').fill('192.168.50.9');
  await card.locator('#helper-addr').blur();
  await card.getByRole('button', { name: 'Generate' }).click();
  const token = await card.locator('#helper-token').inputValue();
  expect(token).toMatch(/^[0-9a-f]{48}$/);
  await card.locator('#helper-run summary').click();
  const cmd = card.locator('#helper-cmd');
  await expect(cmd).toContainText('docker load -i snake-helper-arm64.tar.gz');
  await expect(cmd).toContainText('--network host');
  await expect(cmd).toContainText('SNAKE_TOKEN=' + token);
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
  // The key leaves the router now, and the certificate card says so.
  await section(page, 'networks');
  await expect(card.locator('#mitm-ca')).toContainText('sent to the helper');
  // A helper that answers: its state, its numbers, and the measured link.
  state = 'alive';
  await section(page, 'helper');
  await card.locator('#helper-speed').getByRole('button', { name: 'Refresh' }).click();
  await expect(card.locator('#mitm-helper')).toContainText('intercepting');
  await expect(card.locator('#helper-state')).toContainText('br53');
  await expect(card.locator('#helper-state')).toContainText('linux/arm64, 4 cores');
  await expect(card.locator('#helper-cmd')).toContainText('SNAKE_ROUTER=192.168.50.1:8444');
  await card.locator('#helper-test').click();
  await expect(card.locator('#speed-router')).toContainText('320 Mbit/s');
  await expect(card.locator('#speed-helper')).toContainText('720 Mbit/s');
  await expect(card.locator('#speed-link')).toHaveText('120 Mbit/s');
  // 120 Mbit/s of link carries 60: slower than the router's own 320.
  await expect(card.locator('#speed-verdict')).toContainText('about 60 Mbit/s');
  await expect(card.locator('#speed-verdict')).toContainText('the helper is the slower choice');
});

test('Settings and Interception rows stay inside their cards at every width', async ({ page }) => {
  for (const width of [1300, 820, 360]) {
    await page.setViewportSize({ width, height: 900 });
    await open(page);
    for (const [name, key, text] of [['Settings', 'general', 'Health & failover'], ['Settings', 'dns', 'DoH'], ['Settings', 'updates', 'update available'], ['Settings', 'experiments', 'Risk:'],
      ['Interception', 'overview', 'TLS interception'], ['Interception', 'networks', 'Where interception is on'], ['Interception', 'sites', 'Intercepted sites'], ['Interception', 'helper', 'Helper device'], ['Live viewer', 'live', 'Live viewer']]) {
      await go(page, name);
      await section(page, key);
      await expect(page.locator('#snake .subbody')).toContainText(text);
      // Badges and values of the key/value rows must not reach past the
      // card's padding (a narrow column used to push the badge out), and
      // nothing may make the page scroll sideways.
      const out = await page.locator('#snake .card').evaluateAll((cards) => cards.flatMap((c) => {
        const cs = getComputedStyle(c), r = c.getBoundingClientRect();
        const right = r.right - parseFloat(cs.paddingRight), left = r.left + parseFloat(cs.paddingLeft);
        return [...c.querySelectorAll('.kv > span, .kv .badge')].filter((e) => {
          const x = e.getBoundingClientRect();
          return x.width && (x.right > right + 0.5 || x.left < left - 0.5);
        }).map((e) => e.textContent.slice(0, 40));
      }));
      expect(out, name + ' ' + key + ' at ' + width + 'px').toEqual([]);
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(wide, name + ' ' + key + ' scrolls sideways at ' + width + 'px').toBeLessThanOrEqual(0);
      // The sections sit beside the content only when there is room.
      const dir = await page.locator('#snake .subnav').evaluate((n) => getComputedStyle(n).flexDirection);
      expect(dir, 'at ' + width + 'px').toBe(width >= 1000 ? 'column' : 'row');
    }
  }
});

test('Import shows the Domain VPN Routing importer', async ({ page }) => {
  await open(page);
  await go(page, 'Import');
  await expect(page.locator('#snake')).toContainText('Import from Domain VPN Routing');
  await expect(page.getByRole('button', { name: 'Preview' })).toBeVisible();
});

// ---------- the UI's own controls (src/scripts/controls.js) ----------

test('A dropdown works from the keyboard', async ({ page }) => {
  await open(page);
  await go(page, 'Diagnostics');
  const dd = page.getByLabel('Record type');
  await expect(dd).toHaveRole('combobox');
  await expect(dd).toHaveAttribute('data-value', 'A');
  await dd.focus();
  await dd.press('ArrowDown');
  const list = page.locator('#snake .dd-pop');
  await expect(list.locator('.dd-list')).toHaveRole('listbox');
  await expect(dd).toHaveAttribute('aria-expanded', 'true');
  // The choice in use is the one the keys start from.
  await expect(list.locator('.act')).toHaveText('A');
  await dd.press('ArrowDown');
  const second = await list.locator('.act').textContent();
  expect(await dd.getAttribute('aria-activedescendant')).toBe(await list.locator('.act').getAttribute('id'));
  await dd.press('Enter');
  await expect(list).toHaveCount(0);
  await expect(dd).toHaveAttribute('data-value', second);
  await expect(dd).toBeFocused();
  // Escape closes the list and keeps the value; a letter jumps to a choice.
  await dd.press('Enter');
  await expect(list).toBeVisible();
  await dd.press('Escape');
  await expect(list).toHaveCount(0);
  await expect(dd).toHaveAttribute('data-value', second);
  await dd.press('t');
  await expect(dd).toHaveAttribute('data-value', 'TXT');
  // Space opens the list and takes the choice, as on a native one.
  await dd.press('Space');
  await expect(list).toBeVisible();
  await dd.press('ArrowUp');
  const third = await list.locator('.act').textContent();
  await dd.press('Space');
  await expect(list).toHaveCount(0);
  await expect(dd).toHaveAttribute('data-value', third);
  // A click outside closes it too.
  await dd.click();
  await expect(list).toBeVisible();
  await page.locator('#snake h2').click();
  await expect(list).toHaveCount(0);
});

test('Questions are asked in the page, and Cancel changes nothing', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const rows = page.locator('#snake table tr');
  const before = await rows.count();
  await page.getByRole('button', { name: 'Delete', exact: true }).first().click();
  const dlg = page.getByRole('alertdialog');
  await expect(dlg).toContainText('Delete policy Netflix US?');
  // What destroys something starts on Cancel, so Enter is harmless.
  await expect(dlg.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);
  await expect(rows).toHaveCount(before);
  await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Delete', exact: true }).first().click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
  await expect(rows).toHaveCount(before - 1);
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
});

test('A dialog asks for a name', async ({ page }) => {
  await open(page);
  await go(page, 'Learnings');
  await page.getByRole('button', { name: '+ New group' }).click();
  const dlg = page.getByRole('dialog');
  await expect(dlg).toContainText('Name of the new learning group');
  await expect(dlg.getByRole('textbox')).toBeFocused();
  await dlg.getByRole('textbox').fill('Work calls');
  await page.keyboard.press('Enter');
  await expect(dlg).toHaveCount(0);
  await expect(page.locator('#snake .toast')).toContainText('Group created');
  await expect.poll(() => page.locator('#snake [data-group] input[type=text]').evaluateAll((els) => els.map((e) => e.value))).toContain('Work calls');
});

test('Number, slider, password and address fields', async ({ page }) => {
  await open(page);
  await go(page, 'Settings');
  const health = page.locator('#snake details[data-group=set-health]');
  await health.locator('summary').click();
  // A number has its own buttons, and its label belongs to it.
  const interval = health.getByLabel('Health check interval (s)');
  const was = +(await interval.inputValue());
  await health.getByRole('button', { name: 'Increase' }).first().click();
  await expect(interval).toHaveValue(String(was + 1));
  await expect(page.getByRole('button', { name: 'Save & apply' })).toBeVisible();
  // The slider keeps to its bounds, by keys and by pointer.
  const margin = health.getByRole('slider', { name: 'Auto-switch margin' });
  await expect(margin).toHaveAttribute('aria-valuenow', '20');
  await margin.focus();
  await margin.press('ArrowRight');
  await expect(margin).toHaveAttribute('aria-valuenow', '21');
  await margin.press('End');
  await expect(margin).toHaveAttribute('aria-valuenow', '90');
  await margin.press('Home');
  await expect(margin).toHaveAttribute('aria-valuetext', '1%');
  const box = await margin.locator('.sl-track').boundingBox();
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  const mid = +(await margin.getAttribute('aria-valuenow'));
  expect(mid).toBeGreaterThan(40);
  expect(mid).toBeLessThan(51);
  // What it shows is what would be saved (nothing is saved here: the
  // tests share one daemon).
  await health.locator('summary').click();
  await expect(health.locator('summary')).toBeVisible();
  await health.locator('summary').click();
  await expect(health.getByRole('slider', { name: 'Auto-switch margin' })).toHaveAttribute('aria-valuenow', String(mid));
  // An address that is none is marked, with the reason as its tooltip.
  const url = page.locator('#snake details[data-group=set-health]').getByLabel('Speed test URL');
  const good = await url.inputValue();
  await url.fill('not an address');
  await expect(url).toHaveAttribute('aria-invalid', 'true');
  await url.hover();
  await expect(page.getByRole('tooltip')).toContainText('Not an address');
  await url.fill(good);
  await expect(url).not.toHaveAttribute('aria-invalid', 'true');
  await page.getByRole('button', { name: 'Discard' }).click();
  // A password can be shown.
  await go(page, 'Tunnels');
  const pw = page.locator('#snake .pw');
  await expect(pw.locator('input')).toHaveAttribute('type', 'password');
  await pw.getByRole('button', { name: 'Show password' }).click();
  await expect(pw.locator('input')).toHaveAttribute('type', 'text');
});

test('Titles show as the page\'s own tooltip and still name their control', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  const sw = page.getByRole('switch', { name: 'Policy Netflix US enabled' });
  await expect(sw).toBeChecked();
  await expect(sw).not.toHaveAttribute('title', /./);
  await sw.hover();
  await expect(page.getByRole('tooltip')).toHaveText('Enabled');
  await page.mouse.move(0, 0);
  await expect(page.getByRole('tooltip')).toHaveCount(0);
});

// The Status tab redraws itself every ten seconds; a question that is
// open then must stay open and still get its answer.
test('A dialog stays open while the page redraws', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Emergency disable' }).click();
  const dlg = page.getByRole('alertdialog');
  await expect(dlg).toContainText('Disable Snake now?');
  const status = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/status', { timeout: 15_000 });
  await status;
  await page.waitForTimeout(300);
  await expect(dlg).toBeVisible();
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await expect(dlg).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Emergency disable' })).toBeVisible();
  await expect(page.locator('#snake')).not.toContainText('Snake is DISABLED');
});

test('A long dropdown is searchable, a short one is not', async ({ page }) => {
  await open(page);
  await go(page, 'Diagnostics');
  const pop = page.locator('#snake .dd-pop');
  // Two or three paths: no search field.
  await page.getByLabel('Path').click();
  await expect(pop).toBeVisible();
  await expect(pop.getByRole('combobox')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(pop).toHaveCount(0);
  // Eleven record types: the list opens with the search field focused.
  const dd = page.getByLabel('Record type', { exact: true });
  await dd.click();
  const q = pop.getByRole('combobox', { name: 'Filter choices' });
  await expect(q).toBeFocused();
  await expect(pop.getByRole('option')).toHaveCount(11);
  await q.pressSequentially('a');
  await expect(pop.getByRole('option')).toHaveText(['A', 'AAAA', 'CNAME', 'SOA', 'CAA']);
  await q.pressSequentially('aa');
  await expect(pop.getByRole('option')).toHaveText(['AAAA']);
  // Enter takes the first match; the focus returns to the dropdown.
  await page.keyboard.press('Enter');
  await expect(pop).toHaveCount(0);
  await expect(dd).toHaveAttribute('data-value', 'AAAA');
  await expect(dd).toBeFocused();
  // Arrow keys move through the matches only; no match says so.
  await dd.click();
  await q.fill('s');
  await expect(pop.getByRole('option')).toHaveText(['NS', 'SOA', 'SRV', 'HTTPS']);
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await expect(pop.locator('.act')).toHaveText('SRV');
  await q.fill('zzz');
  await expect(pop.getByRole('option')).toHaveCount(0);
  await expect(pop).toContainText('Nothing matches');
  await page.keyboard.press('Enter');
  await expect(pop).toBeVisible();
  await q.fill('srv');
  await pop.getByRole('option', { name: 'SRV' }).click();
  await expect(dd).toHaveAttribute('data-value', 'SRV');
  // A click elsewhere closes it and keeps the value.
  await dd.click();
  await expect(q).toBeFocused();
  await page.locator('#snake h2').click();
  await expect(pop).toHaveCount(0);
  await expect(dd).toHaveAttribute('data-value', 'SRV');
});

test('The tab icon is the snake, carried inside the page', async ({ page }) => {
  await open(page);
  const href = await page.locator('head link[rel=icon]').getAttribute('href');
  expect(href).toMatch(/^data:image\/svg\+xml,/);
  const svg = decodeURIComponent(href.slice('data:image/svg+xml,'.length));
  expect(svg).toContain('<title>Snake</title>');
  // It is a picture the browser can draw.
  const size = await page.evaluate((src) => new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve([img.naturalWidth, img.naturalHeight]);
    img.onerror = () => reject(new Error('icon does not load'));
    img.src = src;
  }), href);
  expect(size).toEqual([512, 512]);
});

// Last: it installs the harness's fake release, which changes the version
// the harness answers with (put back at the end).
test('Snake moves to a USB drive and back', async ({ page }) => {
  const problems = watch(page);
  await open(page);
  await go(page, 'Settings');
  const box = page.locator('details[data-group=set-storage]');
  await expect(box.locator('summary')).toContainText("in the router's own storage");
  await box.locator('summary').click();
  const stick = box.locator('[data-drive=STICK]');
  await expect(stick.getByRole('button', { name: 'Move here' })).toBeDisabled();
  await expect(stick).toContainText('formatted as vfat');
  await box.locator('[data-drive=SSD]').getByRole('button', { name: 'Move here' }).click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('if it breaks, they are lost');
  await dialog.getByRole('button', { name: 'Move', exact: true }).click();
  await expect(box.locator('#storage-place')).toContainText('Snake is being moved');
  await expect(box.locator('#storage-place')).toContainText('Snake is on the USB drive SSD.');
  await expect(box.locator('[data-drive=SSD]')).toHaveCount(0);
  await expect(stick.getByRole('button', { name: 'Move here' })).toBeDisabled();
  await box.getByRole('button', { name: 'Move back to the router' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Move', exact: true }).click();
  await expect(box.locator('#storage-place')).toContainText("Snake is in the router's own storage.");
  await expect(box.locator('#storage-error')).toHaveCount(0);
  expect(problems).toEqual([]);
});
test('An update shows its progress and reloads the page when the new version runs', async ({ page, request }) => {
  await request.post('/harness/reset');
  try {
    const problems = watch(page);
    await open(page);
    await go(page, 'Settings');
    await section(page, 'updates');
    const bar = page.locator('#upd-bar');
    await expect(bar).toHaveCount(0);
    await page.getByRole('button', { name: 'Install v1.1.0' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Install', exact: true }).click();
    // The download: a status line with the bytes, and the bar moving.
    await expect(bar).toBeVisible();
    await expect(bar).toContainText(/Downloading Snake v1\.1\.0: .* of 3\.0 MB \(\d+%\)/);
    const track = bar.getByRole('progressbar');
    const at = async () => Number(await track.getAttribute('aria-valuenow'));
    const first = await at();
    await expect.poll(at).toBeGreaterThan(first);
    await expect(bar.locator('.upd-steps .on')).toHaveText('2 Download');
    // No second install while one runs.
    await expect(page.getByRole('button', { name: 'Install v1.1.0' })).toBeDisabled();
    // The bar follows to another tab.
    await go(page, 'Overview');
    await expect(bar).toBeVisible();
    await expect(bar).toContainText('Snake v1.1.0 is installed. Restarting Snake');
    await expect(bar.locator('.upd-steps .on')).toHaveText('5 Restart');
    // The new version answers: the page loads again by itself.
    const loaded = page.waitForEvent('load');
    await expect(bar).toContainText('Snake v1.1.0 is running. Reloading the page');
    await loaded;
    await expect(page.locator('#snake .toast')).toContainText('Snake v1.1.0 is running');
    await expect(page.locator('#snake h2')).toContainText('v1.1.0');
    await expect(page.locator('#upd-bar')).toHaveCount(0);
    expect(problems).toEqual([]);
  } finally {
    await request.post('/harness/reset');
  }
});

test('A release file from this device is checked and installed', async ({ page, request }) => {
  await request.post('/harness/reset');
  try {
    const file = async (v) => ({ name: 'snake-arm64', mimeType: 'application/octet-stream', buffer: await (await request.get('/harness/release-file?version=' + v)).body() });
    const sums = async (v) => ({ name: 'SHA256SUMS.txt', mimeType: 'text/plain', buffer: await (await request.get('/harness/release-sums?version=' + v)).body() });
    await open(page);
    await go(page, 'Settings');
    await section(page, 'updates');
    const box = page.locator('#upd-file'), dialog = page.getByRole('alertdialog');
    const choose = async (button, files) => {
      const picker = page.waitForEvent('filechooser');
      await box.getByRole('button', { name: button }).click();
      await (await picker).setFiles(files);
    };
    // Not a program: refused, with the file to choose.
    const refused = page.waitForResponse('**/api/update/upload');
    await choose('Upload a file…', { name: 'notes.pdf', mimeType: 'application/pdf', buffer: Buffer.alloc(3 << 20, 'x') });
    expect((await refused).status()).toBe(400);
    await expect(box.getByRole('alert')).toContainText('this is not a Snake release file (choose snake-');
    problems.length = 0; // the refusal above, which the browser logs

    // GitHub does not answer: the checksums are asked for, then the user's word.
    await choose('Upload a file…', await file('v1.3.0'));
    await expect(box).toContainText('Uploaded: Snake v1.3.0 not confirmed by GitHub');
    await expect(box).toContainText('GitHub returned 403 Forbidden');
    await expect(box.getByRole('button', { name: 'Install v1.3.0' })).toHaveCount(0);
    await choose('Add SHA256SUMS…', await sums('v1.3.0'));
    await expect(dialog).toContainText('NOT CONFIRMED BY GITHUB');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(box.getByRole('button', { name: 'Install v1.3.0' })).toBeVisible();
    await box.getByRole('button', { name: 'Discard' }).click();
    await expect(box.getByRole('button', { name: 'Upload a file…' })).toBeVisible();

    // Both files at once, and GitHub confirms: one question, then it installs.
    await choose('Upload a file…', [await file('v1.2.0'), await sums('v1.2.0')]);
    await expect(dialog).toContainText('Install Snake v1.2.0 from the uploaded file');
    await expect(dialog).not.toContainText('NOT CONFIRMED');
    const loaded = page.waitForEvent('load');
    await dialog.getByRole('button', { name: 'Install', exact: true }).click();
    const bar = page.locator('#upd-bar');
    await expect(bar).toContainText('Snake v1.2.0 is installed. Restarting Snake');
    await expect(bar.locator('.upd-steps')).not.toContainText('Download');
    await loaded;
    await expect(page.locator('#snake .toast')).toContainText('Snake v1.2.0 is running');
  } finally {
    await request.post('/harness/reset');
  }
});

test('The snakey server lets chosen home networks connect to its devices', async ({ page }) => {
  // The harness router has the main network only: add a guest network and
  // one that shares the main network's bridge to what the API reports.
  await page.route('**/api/experiments', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.networks = [{ name: 'Main network', ifname: 'br0', subnet: '192.168.50.0/24', main: true, enabled: true },
      { name: 'Guest', ifname: 'br53', subnet: '192.168.53.0/24', enabled: true }, { name: 'IoT', shared: true, enabled: true }];
    await route.fulfill({ response: res, json: body });
  });
  await open(page);
  await go(page, 'Snakey server');
  const homes = page.locator('#snake [data-snakey-server] [data-snakey-homes]');
  const main = page.getByLabel('May connect to devices: Main network (br0, 192.168.50.0/24)');
  const guest = page.getByLabel('May connect to devices: Guest (br53, 192.168.53.0/24)');
  const shared = homes.locator('label', { hasText: 'IoT (shares the main network)' }).locator('input');
  const saved = async () => {
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
    const cfg = await page.evaluate(async () => (await fetch('/api/config', { headers: { Authorization: 'Bearer testtoken' } })).json());
    return cfg.snakey_server.home_networks;
  };
  // Nothing chosen: the main network only, and what shares its bridge follows it.
  await expect(homes).toContainText('Guest (br53, 192.168.53.0/24)');
  await expect(main).toBeChecked();
  await expect(guest).not.toBeChecked();
  await expect(shared).toBeChecked();
  await expect(shared).toBeDisabled();
  await guest.check();
  expect(await saved()).toEqual(['br0', 'br53']);
  await expect(guest).toBeChecked();
  // No network at all is a choice too, kept apart from "nothing chosen".
  await guest.uncheck();
  await main.uncheck();
  await expect(shared).not.toBeChecked();
  expect(await saved()).toEqual(['none']);
  await expect(main).not.toBeChecked();
  await main.check();
  expect(await saved()).toEqual(['br0']);
  // The list is still there after a save, without a reload.
  await expect(guest).toBeVisible();

  // A chosen network that the router no longer has is listed, so it can
  // be taken out; without it, "none" is saved, not the leftover.
  await page.evaluate(async () => {
    const h = { Authorization: 'Bearer testtoken', 'Content-Type': 'application/json' };
    const cfg = await (await fetch('/api/config', { headers: h })).json();
    cfg.snakey_server.home_networks = ['br54'];
    await (await fetch('/api/config', { method: 'PUT', headers: h, body: JSON.stringify(cfg) })).json();
  });
  await page.reload();
  await expect(page.locator('#snake')).not.toContainText('Loading...');
  await go(page, 'Snakey server');
  const gone = page.getByLabel('May connect to devices: br54 (no such network now)');
  await expect(gone).toBeChecked();
  await expect(main).not.toBeChecked();
  await gone.click();
  await expect(gone).toHaveCount(0);
  expect(await saved()).toEqual(['none']);
  await main.check();
  expect(await saved()).toEqual(['br0']);
});

// Starts a wait on the router's own server and joins it from a new tunnel
// of the same router: the card of the server and the names of its icons.
async function pairItself(page, address) {
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(page.getByRole('img', { name: 'QR code with this router\'s address' })).toBeVisible();
  const icons = card.locator('[aria-label^="Icons: "]');
  await expect(icons.locator('svg')).toHaveCount(10); // each with its colour's mark
  const names = (await icons.getAttribute('aria-label')).slice('Icons: '.length).split(', ');
  expect(names).toHaveLength(5);
  await go(page, 'Tunnels');
  await page.getByRole('button', { name: '+ Add Snakey tunnel' }).click();
  await page.getByLabel('Server address for skx2').fill(address);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect(page.getByText('Enter the 5 icons the server shows')).toBeVisible();
  const pick = async (name) => {
    await page.getByRole('group', { name: 'Color', exact: true }).getByRole('button', { name: name.split(' ')[0] }).click();
    await page.getByRole('group', { name: 'Icons to choose from' }).getByRole('button', { name, exact: true }).click();
  };
  return { card, names, pick };
}

test('A device pairs with the snakey server by entering its icons', async ({ page }) => {
  const { card, names, pick } = await pairItself(page, '127.0.0.1');
  const pair = page.getByRole('button', { name: 'Pair now' });
  // Undo takes a wrong one back.
  await pick('Red Fork');
  await page.getByRole('button', { name: 'Undo' }).click();
  for (const name of names) {
    await expect(pair).toBeDisabled();
    await pick(name);
  }
  await expect(page.getByText('Entered 5 of 5: ' + names.join(', '))).toBeVisible();
  await pair.click();
  // Nobody confirms on the server; the tunnel gets its configuration.
  await expect(page.locator('#snake .toast', { hasText: 'Save & apply to connect' })).toBeVisible();
  await expect(page.getByLabel('Snakey configuration of skx2')).toHaveValue(/"server_pin"/);
  await go(page, 'Snakey server');
  await expect(card).toContainText('was added and has the invite');
  // The server added the device and saved it.
  const cfg = await page.evaluate(async () => (await fetch('/api/config', { headers: { Authorization: 'Bearer testtoken' } })).json());
  expect(cfg.snakey_server.devices.map((d) => d.name)).toContain('router');
  await page.getByRole('button', { name: 'Discard' }).click();
});

test('Wrong icons stop the pairing on both sides', async ({ page }) => {
  const { card, names, pick } = await pairItself(page, 'snakey-pair:127.0.0.1:7445');
  // Only the colour is wrong.
  names[4] = (names[4].startsWith('Red ') ? 'Blue ' : 'Red ') + names[4].slice(names[4].indexOf(' ') + 1);
  for (const name of names) await pick(name);
  await page.getByRole('button', { name: 'Pair now' }).click();
  await expect(page.locator('#snake')).toContainText('the icons differ from those of the server');
  await go(page, 'Snakey server');
  await expect(card).toContainText('sent wrong icons');
  await page.getByRole('button', { name: 'Discard' }).click();
});

test('An older device compares icons only when chosen', async ({ page }) => {
  const icons = (ns) => ns.map((n) => ({ n, name: 'Icon ' + n, svg: '<svg viewBox="0 0 32 32"></svg>' }));
  const st = { id: 'a', state: 'waiting', enter: icons([1, 2, 3, 4, 5]).map((ic, color) => ({ ...ic, color })), older: { from: '192.168.50.9', icons: icons([8, 9, 10, 11, 12, 13, 14]) }, addresses: ['192.168.50.1:7445'], nearby: true, until: Date.now() + 600000 };
  let answered;
  await page.route('**/api/snakey/pair/wait**', (route) => {
    if (route.request().url().endsWith('/answer')) answered = route.request().postDataJSON();
    return route.fulfill({ json: st });
  });
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(card).toContainText('connected from 192.168.50.9');
  await expect(card.locator('[aria-label^="Icons: Icon 1,"]')).toBeVisible();
  await card.getByRole('button', { name: 'Compare icons instead' }).click();
  await expect(card.locator('[aria-label^="Icons: Icon 8,"]')).toBeVisible();
  // The device goes, or its person says no: that is told.
  const older = st.older;
  delete st.older;
  await expect(card).toContainText('The older device left or said the icons differ');
  st.older = older;
  await card.getByRole('button', { name: 'They match' }).click();
  await expect(card).toContainText('Waiting for the device to confirm too');
  expect(answered).toEqual({ match: true });
});

test('A device that pairs while the page has unsaved changes is kept', async ({ page }) => {
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  const row = { name: 'late', pin: 'sha256:' + 'ab'.repeat(32) };
  let polls = 0, canceled = false;
  await page.route('**/api/snakey/pair/wait**', (route) => {
    const url = route.request().url();
    if (url.endsWith('/cancel')) canceled = true;
    // Stopped while the device is being added: it is added all the same.
    const done = canceled && ++polls > 1;
    return route.fulfill({ json: { id: 'a', state: done ? 'done' : 'waiting', device: done ? 'late' : undefined, pin: done ? row.pin : undefined, enter: [], nearby: true, until: Date.now() + 600000 } });
  });
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(card).toContainText('Enter these icons');
  await go(page, 'Tunnels');
  await page.getByRole('button', { name: '+ Add Snakey tunnel' }).click(); // an unsaved change
  await go(page, 'Snakey server');
  await page.route('**/api/settings', async (route) => {
    const res = await route.fetch();
    const cfg = await res.json();
    const server = cfg.network.platform.snakey_server;
    server.devices = (server.devices || []).concat(row);
    return route.fulfill({ json: cfg });
  });
  await card.getByRole('button', { name: 'Stop', exact: true }).click();
  await expect(card).toContainText('Paired: late was added');
  await expect(card.getByLabel('Let late hand out passes')).toHaveCount(1);
  await page.unroute('**/api/settings');
  await page.getByRole('button', { name: 'Discard' }).click();
});

test('A device that was added but got no invite is shown, also after a lost answer', async ({ page }) => {
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  let gets = 0;
  await page.route('**/api/snakey/pair/wait**', (route) => {
    const url = route.request().url(), get = route.request().method() === 'GET';
    if (get && ++gets === 1) return route.fulfill({ status: 502, json: {} }); // snake is busy
    const over = get && gets > 1;
    return route.fulfill({ json: { id: 'b', state: over ? 'failed' : 'waiting', device: over ? 'late' : undefined, pin: over ? 'sha256:' + 'cd'.repeat(32) : undefined, error: over ? 'late was added, but went away' : undefined, enter: [], nearby: true, until: Date.now() + 600000 } });
  });
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(card).toContainText('Enter these icons');
  await page.route('**/api/settings', async (route) => {
    const cfg = await (await route.fetch()).json();
    const server = cfg.network.platform.snakey_server;
    server.devices = (server.devices || []).concat({ name: 'late', pin: 'sha256:' + 'cd'.repeat(32) });
    return route.fulfill({ json: cfg });
  });
  await card.getByRole('button', { name: 'Stop', exact: true }).click();
  await expect(card).toContainText('late was added, but went away');
  await expect(card.getByLabel('Let late hand out passes')).toHaveCount(1);
  await page.unroute('**/api/settings');
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes('502'))); // the 502 made here
});

test('Saving keeps a device the router adds just now, and brings no other back', async ({ page }) => {
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  const row = (name, x) => ({ name, pin: 'sha256:' + x.repeat(32) });
  let gets = 0, adding = false, saved;
  await page.route('**/api/snakey/pair/wait**', (route) => {
    // The page's own look hangs, so that only saving asks.
    if (route.request().method() === 'GET' && !adding) return route.fulfill({ status: 502, json: {} });
    if (adding) gets++;
    return route.fulfill({ json: { id: 'c', state: adding && gets > 1 ? 'done' : 'waiting', device: gets > 1 ? 'late' : undefined, pin: adding ? row('', 'ab').pin : undefined, enter: [], nearby: true, until: Date.now() + 600000 } });
  });
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(card).toContainText('Enter these icons');
  await go(page, 'Tunnels');
  await page.getByRole('button', { name: '+ Add Snakey tunnel' }).click(); // an unsaved change
  await go(page, 'Snakey server');
  await page.route('**/api/settings', async (route) => {
    if (route.request().method() === 'PUT') { saved = route.request().postDataJSON(); return route.fulfill({ status: 400, json: { error: 'not saved in this test' } }); }
    const cfg = await (await route.fetch()).json();
    // "gone" was removed on this page and not saved.
    const server = cfg.network.platform.snakey_server;
    server.devices = [row('gone', 'ef'), row('late', 'ab')];
    return route.fulfill({ json: cfg });
  });
  adding = true;
  await page.getByRole('button', { name: 'Save & apply' }).first().click();
  await expect.poll(() => saved ? saved.network.platform.snakey_server.devices.map((d) => d.name).join() : '').toMatch(/^phone(,router)?,late$/);
  await page.unroute('**/api/settings');
  await page.getByRole('button', { name: 'Discard' }).click();
  problems.splice(0, problems.length, ...problems.filter((p) => !/502|400/.test(p))); // made here
});

test('Icons of a wait that is over are taken down', async ({ page }) => {
  await open(page);
  await go(page, 'Snakey server');
  const card = page.locator('#snake [data-snakey-server]');
  await page.getByRole('button', { name: 'Pair a device (icons)' }).click();
  await expect(card.locator('[aria-label^="Icons: "]')).toBeVisible();
  await page.route('**/api/snakey/pair/wait/*', (route) => route.fulfill({ status: 404, json: { error: 'this pairing is over: start again' } }));
  await expect(card).toContainText('this wait is over');
  await expect(card.locator('[aria-label^="Icons: "]')).toHaveCount(0);
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes('404'))); // the 404 made here
});

// Every choice of every dropdown on the page: what is stored, not what is
// shown. Also in the editors of the first policy.
async function stored(page) {
  await page.goto('/#token=' + TOKEN);
  await expect(page.locator('#snake .tabs')).toBeVisible();
  const out = {}, pop = page.locator('#snake .dd-pop');
  const read = async (where) => {
    const shut = page.locator('#snake details:not([open]) > summary:visible');
    while (await shut.count()) await shut.first().click();
    const dds = page.locator('#snake button[data-value]:visible');
    for (let i = 0; i < await dds.count(); i++) {
      await dds.nth(i).click();
      out[where + ' ' + i] = await pop.locator('[role=option]').evaluateAll((o) => o.map((x) => x.dataset.value));
      await page.keyboard.press('Escape');
      await expect(pop).toHaveCount(0);
    }
  };
  for (const [tabNo, name] of [[1, 'activity'], [2, 'policies'], [3, 'exits'], [4, 'library'], [5, 'devices'], [6, 'settings']]) {
    await page.locator('#snake .tabs .tab').nth(tabNo).click();
    if (name === 'policies') await page.locator('#snake table tr button').nth(2).click(); // Edit
    const subs = page.locator('#snake .subnav .subtab');
    const n = await subs.count();
    if (!n) await read(name);
    for (let i = 0; i < n; i++) { await subs.nth(i).click(); await read(name + i); }
  }
  return out;
}

for (const [locale, lang, title] of [['zh-CN', 'zh-Hans', '分流隧道'], ['zh-TW', 'zh-Hant', '分割通道'], ['ja-JP', 'ja', 'スプリットトンネリング'], ['ko-KR', 'ko', '분할 터널링']]) {
  test(`The page is in the browser's language: ${lang}`, async ({ browser }) => {
    const ctx = await browser.newContext({ locale });
    const page = await ctx.newPage();
    const bad = watch(page);
    await page.goto('/#token=' + TOKEN);
    const body = page.locator('#snake');
    await expect(body).toHaveAttribute('lang', lang);
    await expect(body.locator('h2')).toContainText(title);
    // The daemon's own texts too.
    await expect(body).toContainText('wgc1');
    await expect(body).not.toContainText('interface down');
    await expect(body).not.toContainText('Emergency disable');
    expect(bad).toEqual([]);
    await ctx.close();
  });
}

test('Another language stores the same choices', async ({ page, browser }) => {
  test.slow();
  const ctx = await browser.newContext({ locale: 'ja-JP' });
  const [en, ja] = await Promise.all([stored(page), ctx.newPage().then(stored)]);
  expect(Object.keys(en).length).toBeGreaterThan(8);
  // The policy editor's IPv6 choice is among them.
  expect(Object.values(en)).toContainEqual(['tunnel', 'block', 'off']);
  expect(ja).toEqual(en);
  await ctx.close();
});

test('What is typed while a rule list is tidied or saved is kept', async ({ page }) => {
  await open(page);
  await go(page, 'Rule lists');
  await page.getByRole('button', { name: '+ New list' }).click();
  const ta = page.locator('#snake textarea.redit-ta >> nth=0'), status = page.locator('#snake .redit-status');
  // Types at the end while the daemon's answer to what act() asks is held.
  const typeDuring = async (url, act, text) => {
    let arrived, release, first = true;
    const asked = new Promise((r) => { arrived = r; }), held = new Promise((r) => { release = r; });
    await page.route(url, async (route) => {
      if (!first) return route.continue();
      first = false;
      const response = await route.fetch();
      arrived();
      await held;
      return route.fulfill({ response });
    });
    await act();
    await asked;
    await ta.press('ControlOrMeta+End');
    await ta.pressSequentially(text);
    release();
  };
  const tidy = () => page.getByRole('button', { name: 'Tidy' }).click();
  await ta.fill('@name Typed\nb.example\n\n\n\na.example\n');
  await expect(status).toContainText('2 suffix');
  await typeDuring('**/api/rulefile/parse', tidy, 'c.example');
  await expect(status).toContainText('3 suffix');
  await expect(ta).toHaveValue(/c\.example$/);
  // Nothing typed meanwhile: it is tidied.
  await tidy();
  await expect(ta).toHaveValue(/^# snake rules v1\n@name Typed\n/);
  // Text typed during a save still counts as not saved.
  await typeDuring('**/api/lists/**', () => ta.press('ControlOrMeta+s'), 'd.example\n@name Renamed\n');
  await expect(page.locator('#snake .toast')).toContainText('Saved rule list Typed');
  // The new name renames the list that was saved.
  await ta.press('ControlOrMeta+s');
  await expect(page.locator('#snake .toast', { hasText: 'Saved rule list Renamed' })).toBeVisible();
  const headers = { Authorization: 'Bearer ' + TOKEN };
  const cfg = await (await page.request.get('/api/config', { headers })).json();
  expect(cfg.rule_lists.map((l) => l.name).filter((n) => /Typed|Renamed/.test(n))).toEqual(['Renamed']);
  await typeDuring('**/api/lists/**', () => ta.press('ControlOrMeta+s'), 'e.example');
  await expect(page.locator('#snake .toast', { hasText: 'Saved rule list Renamed' })).toHaveCount(2);
  await page.getByRole('button', { name: 'Back', exact: true }).click();
  await expect(page.locator('#snake')).toContainText('Discard unsaved changes to this list?');
  await page.request.delete('/api/lists/Renamed', { headers });
});

test('Extensions: write one, allow its code, try it, change it, delete it', async ({ page }) => {
  const shot = async (name) => { if (process.env.SNAKE_SHOTS) await page.screenshot({ path: process.env.SNAKE_SHOTS + '/ext-' + name + '.png', fullPage: true }); };
  await open(page);
  await go(page, 'Extensions');
  const body = page.locator('#snake'), code = page.getByLabel('The code'), card = page.locator('[data-extension="work-hours"]');
  await expect(body).toContainText('No extensions yet.');

  // The line of an error is marked, and nothing can be tried.
  await page.getByRole('button', { name: '+ New extension' }).click();
  await expect(body).toContainText('The code runs. It has: connection.');
  await code.fill('function connection(c) {\n  return c.port ===;\n}\n');
  await expect(body).toContainText('Line 2: ');
  await expect(body.locator('.g-err')).toHaveText('2');
  await expect(page.getByRole('button', { name: 'Try it' })).toBeDisabled();
  await shot('error');

  // Colours, which stay in place while the router reads what was typed.
  const word = (kind, text) => body.locator('.redit-hl .c-' + kind, { hasText: text });
  await expect(word('word', 'return')).toHaveCount(1);
  await expect(word('call', 'connection')).toHaveCount(1);
  await page.route('**/api/colours*', (r) => r.fulfill({ status: 500, json: {} }));
  await code.fill('// <b>new</b>\nfunction connection(c) {\n  return c.port ===;\n}\n');
  await expect(word('word', 'return')).toHaveCount(1);
  await expect(body.locator('.redit-hl')).toContainText('<b>new</b>');
  await page.unroute('**/api/colours*');
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes('500'))); // made here
  await code.press('End');
  await code.pressSequentially(' ');
  await expect(word('comment', '// <b>new</b>')).toHaveCount(1);

  // Tried without being allowed or saved: it has no effect.
  await code.fill('function connection(c) {\n  log("asked <b>" + c.names[0]);\n  return c.names[0] === "www.example.com" && "work";\n}\n');
  await expect(body).toContainText('The code runs. It has: connection.');
  await page.getByRole('button', { name: 'Try it' }).click();
  await page.getByRole('button', { name: 'Ask about this connection' }).click();
  await expect(body).toContainText('It says "work": a rule that asks for this word takes the connection.');
  await expect(body.locator('.xt-log')).toHaveText('asked <b>www.example.com');
  await shot('try');

  // Leaving asks first.
  await tab(page, 'Overview').click();
  await expect(page.locator('#snake dialog')).toContainText('Discard unsaved changes to this extension?');
  await page.locator('#snake dialog').getByRole('button', { name: 'Cancel' }).click();
  await page.getByLabel('Name', { exact: true }).fill('work-hours');
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await expect(card).toContainText('Does not run: you have not allowed it here yet');
  await expect(card).toContainText('no policy uses it');

  // The question shows the code and all that it may see.
  await card.getByRole('button', { name: 'Allow…' }).click();
  await expect(body).toContainText('also passwords and what keeps you logged in');
  await expect(body.locator('.xt-code')).toContainText('c.names[0] === "www.example.com"');
  await expect(body.locator('.xt-code .c-string', { hasText: '"www.example.com"' })).toHaveCount(1);
  await shot('allow');
  await page.getByRole('button', { name: 'Allow', exact: true }).click();
  await expect(card).toContainText('Allowed');

  // Changed code is asked about again, with what changed.
  await card.getByRole('button', { name: 'Edit' }).click();
  await code.fill((await code.inputValue()).replace('"work"', '"play"'));
  await page.getByRole('button', { name: 'Save & apply' }).click();
  await expect(card).toContainText('its code changed since you allowed it');
  await card.getByRole('button', { name: 'Allow…' }).click();
  await expect(body.locator('.xt-new')).toHaveCount(1);
  await expect(body.locator('.xt-gone')).toContainText('"work"');
  await page.getByLabel('Show only what changed').check();
  await expect(body.locator('.xt-code > div')).toHaveCount(2);
  await shot('changed');
  await page.getByRole('button', { name: 'Allow', exact: true }).click();

  // It can run without changing anything, and count later.
  await expect(card).toContainText('Allowed');
  await card.getByRole('button', { name: 'Permissions…' }).click();
  await page.getByLabel('Only watch: it runs, but changes nothing.').check();
  // A failure does not take the choice back, as the next click would allow more.
  await page.route('**/api/extensions/work-hours/allow*', (r) => r.fulfill({ status: 409, json: { error: 'it changed' } }), { times: 1 });
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(body).toContainText('it changed');
  await expect(page.getByLabel('Only watch: it runs, but changes nothing.')).toBeChecked();
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes('409'))); // made here
  await shot('watch');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(card).toContainText('Only watches: its log says what it would do');
  await card.getByRole('button', { name: 'Permissions…' }).click();
  await expect(page.getByLabel('Only watch: it runs, but changes nothing.')).toBeChecked();
  await page.getByLabel('Only watch: it runs, but changes nothing.').uncheck();
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(card).toContainText('Allowed');

  await card.getByRole('button', { name: 'Do not allow any more' }).click();
  await expect(card).toContainText('Does not run');
  await card.getByRole('button', { name: 'Log' }).click();
  await expect(body).toContainText('Nothing yet.');
  await page.getByRole('button', { name: 'Back' }).click();
  await shot('list');

  await card.getByRole('button', { name: 'Delete' }).click();
  await page.locator('#snake dialog').getByRole('button', { name: 'Delete' }).click();
  await expect(card).toHaveCount(0);
  await expect(body).toContainText('No extensions yet.');
});

test('Extensions: what the code asks for is switched on by itself, and what it stored is shown', async ({ page }) => {
  const shot = async (name) => { if (process.env.SNAKE_SHOTS) await page.screenshot({ path: process.env.SNAKE_SHOTS + '/ext-' + name + '.png', fullPage: true }); };
  await open(page);
  await go(page, 'Extensions');
  const body = page.locator('#snake'), card = page.locator('[data-extension="counter"]');
  await page.getByRole('button', { name: '+ New extension' }).click();
  await page.getByLabel('Name', { exact: true }).fill('counter');
  await page.getByLabel('The code').fill('// @storage\n// @shared ads\n// @network example.org\n// @network !private.example.org\n// @message to sorter\n// @timer tidy every 10m\nfunction connection(c) {\n  storage.set("seen", "1");\n  return false;\n}\n');
  await page.getByRole('button', { name: 'Save & apply' }).click();

  // Each wish has a switch, and all are off.
  await card.getByRole('button', { name: 'Allow…' }).click();
  await expect(body.getByRole('checkbox')).toHaveCount(6); // and "Only watch"
  for (const c of await body.getByRole('checkbox').all()) await expect(c).not.toBeChecked();
  await expect(body).toContainText('Never to private.example.org and everything below it');
  await expect(body).toContainText('it could know this, and send it to the sites named above:');
  await expect(body.getByRole('listitem').filter({ hasText: /^The sites you visit$|^the sites you visit$/ })).toHaveCount(1);
  await expect(page.getByLabel('Run by itself every 10 minutes')).toBeVisible();
  await page.getByLabel('Keep its own values on this device').check();
  await shot('wishes');
  await page.getByRole('button', { name: 'Allow', exact: true }).click();
  await expect(card).toContainText('Allowed');

  // The switches stay as they were set, and can be changed later.
  await card.getByRole('button', { name: 'Permissions…' }).click();
  await expect(page.getByLabel('Keep its own values on this device')).toBeChecked();
  await expect(page.getByLabel('Send anything it knows to example.org and everything below it')).not.toBeChecked();
  await page.getByLabel('Read and write the shared storage “ads” on this device').check();
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(card).toContainText('Allowed');

  await card.getByRole('button', { name: 'Storage' }).click();
  await expect(body.locator('[data-area]')).toHaveCount(2);
  await expect(body).toContainText('Its own storage');
  await expect(body).toContainText('Shared storage ads');
  await expect(body).toContainText('Nothing in it');
  await shot('storage');
  const empty = async (n) => {
    await body.locator('[data-area]').nth(n).getByRole('button', { name: 'Empty' }).click();
    await expect(page.locator('#snake dialog')).toContainText('Delete everything in this storage?');
    await page.locator('#snake dialog').getByRole('button', { name: 'Empty' }).click();
    await expect(page.locator('#snake dialog')).toHaveCount(0);
  };
  await empty(0);
  await page.getByRole('button', { name: 'Back' }).click();

  // Emptied at once; what the router did not empty comes back.
  const full = ['own', 'shared'].map((area, i) => ({ area, name: i ? 'ads' : '', size: 2000, count: 2, holds: ['the sites you visit'], values: [{ name: 'a<b>', value: 'one ' + area }] }));
  await page.route('**/api/extensions/counter/storage*', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: full }) : new Promise((done) => setTimeout(done, 700)).then(() => r.fulfill({ status: 500, json: { error: 'the file is damaged' } }))));
  await card.getByRole('button', { name: 'Storage' }).click();
  await expect(body).toContainText('2 values · 2 KB');
  await expect(body).toContainText('a<b>  one own');
  await empty(0);
  await expect(body.locator('[data-area]').nth(0)).toContainText('Nothing in it');
  await empty(1);
  await expect(body.locator('[data-area]').nth(0)).toContainText('one own');
  await expect(body.locator('[data-area]').nth(1)).toContainText('one shared');
  await page.unroute('**/api/extensions/counter/storage*');
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes('500'))); // those made here
  await page.getByRole('button', { name: 'Back' }).click();

  await card.getByRole('button', { name: 'Delete' }).click();
  await page.locator('#snake dialog').getByRole('button', { name: 'Delete' }).click();
  await expect(card).toHaveCount(0);
});

// The page works with the settings in the format of the Snake Apps; the router
// keeps them in its own. Read here in the router's own.
test('What is changed on the page is what the router has', async ({ page }) => {
  const headers = { Authorization: 'Bearer ' + TOKEN };
  const config = async () => { const c = await (await page.request.get('/api/config', { headers })).json(); delete c.revision; return c; };
  const save = async () => {
    const answer = page.waitForResponse((r) => r.url().endsWith('/api/settings') && r.request().method() === 'PUT');
    await page.getByRole('button', { name: 'Save & apply' }).first().click();
    const r = await answer;
    expect(r.ok() ? '' : await r.text()).toBe('');
    await expect(page.getByRole('button', { name: 'Save & apply' })).toHaveCount(0);
  };
  const before = await config();
  await open(page);

  // Nothing changed: saving leaves everything as it is.
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  await page.getByRole('button', { name: 'Update policy' }).click();
  await save();
  const same = await config();
  expect(same).toEqual(before);

  // A device group, a friendly name, a tunnel and a setting of each part.
  await go(page, 'Devices & groups');
  await page.getByRole('button', { name: '+ New group' }).click();
  await page.getByLabel('Group name').last().fill('Couch');
  await page.getByLabel('Group name').last().press('Tab');
  const name = page.locator('#snake table tr').nth(1).locator('input').first();
  const mac = await page.locator('#snake table tr').nth(1).locator('td').nth(1).textContent();
  await name.fill('My TV');
  await name.press('Tab');
  await go(page, 'Tunnels');
  await page.getByRole('button', { name: '+ Add WireGuard tunnel' }).click();
  await page.locator('#snake textarea[aria-label^="WireGuard configuration"]').last().fill('[Interface]\nPrivateKey = ' + 'A'.repeat(43) + '=\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = ' + 'B'.repeat(42) + 'A=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n');
  await go(page, 'Settings');
  await section(page, 'dns');
  await choose(page.getByLabel('Block DNS over TLS (port 853)'), 'always');

  // A new policy, with a DNS server that is switched off.
  await go(page, 'Policies');
  await page.getByRole('button', { name: '+ New policy' }).click();
  await page.locator('#pol-name').fill('Sofa');
  await page.getByRole('button', { name: /Add (tunnel|main)/ }).first().click();
  const leak = page.locator('[data-group="pol-leak"]');
  await leak.locator('summary').click();
  await page.getByLabel('Resolver address').fill('');
  await page.locator('[data-group="pol-rules"] textarea').first().fill('sofa.example');
  await page.getByRole('button', { name: 'Add policy' }).click();
  await expect(page.locator('#snake .toast', { hasText: "Enter the resolver's address" })).toBeVisible();
  await page.getByLabel('Resolver address').fill('1.1.1.1');
  await leak.getByLabel(/^Resolve policy domains/).uncheck();
  await choose(page.getByLabel('IPv6', { exact: true }), 'off');
  await choose(page.getByLabel('WebRTC', { exact: true }), 'off');
  await choose(page.getByLabel('Tunnel selection'), 'speed');
  await page.getByLabel(/^Disconnect when idle/).check();
  await page.getByRole('button', { name: 'Add policy' }).click();
  await save();

  const now = await config(), sofa = now.policies.at(-1);
  expect(now.groups.at(-1)).toEqual({ name: 'Couch', macs: [] });
  expect(now.devices.find((d) => d.mac === mac)).toEqual({ name: 'My TV', mac });
  expect(now.wireguard.length).toBe((before.wireguard || []).length + 1);
  expect(now.settings.block_dot).toBe('always');
  expect(sofa).toMatchObject({ name: 'Sofa', domains: ['sofa.example'], selection: 'speed', stop_idle: true, kill_switch: true, devices: [],
    leak: { dns_via_tunnel: false, dns_server: '1.1.1.1', dns_protocol: 'udp', ipv6: 'off', webrtc: 'off', hijack_dns: true, block_doh: true, ech: 'relay' } });

  // Devices, a group and an exclusion go through the editor as they are, a
  // renamed group is followed, and a DNS server can be switched off and on.
  const full = structuredClone(now), p = full.policies.at(-1);
  p.devices = ['group:Couch', '02:00:00:00:00:11', '10.6.0.0/24']; p.exclude_devices = ['02:00:00:00:00:12'];
  p.leak = { ...p.leak, dns_via_tunnel: true, dns_protocol: 'doh', dns_tls_name: 'dns.example', dns_doh_path: '/q', ipv6: 'block', webrtc: 'track' };
  expect((await page.request.put('/api/config', { headers, data: full })).ok()).toBe(true);
  const want = await config();
  await page.reload();
  await expect(page.locator('#snake')).not.toContainText('Loading...');
  const edit = async (change) => {
    await go(page, 'Policies');
    await page.locator('#snake tr', { hasText: 'Sofa' }).getByRole('button', { name: 'Edit', exact: true }).click();
    await change();
    await page.getByRole('button', { name: 'Update policy' }).click();
    await save();
  };
  const dns = async (on) => {
    if (!(await leak.evaluate((d) => d.open))) await leak.locator('summary').click();
    await leak.getByLabel(/^Resolve policy domains/).setChecked(on);
  };
  await edit(async () => {});
  expect(await config()).toEqual(want);
  await edit(() => dns(false));
  want.policies.at(-1).leak.dns_via_tunnel = false;
  expect(await config()).toEqual(want);
  await edit(() => dns(true));
  want.policies.at(-1).leak.dns_via_tunnel = true;
  expect(await config()).toEqual(want);
  await go(page, 'Devices & groups');
  await page.getByLabel('Group name').last().fill('Den');
  await page.getByLabel('Group name').last().press('Tab');
  await save();
  want.groups.at(-1).name = 'Den';
  want.policies.at(-1).devices[want.policies.at(-1).devices.indexOf('group:Couch')] = 'group:Den';
  expect(await config()).toEqual(want);

  const r = await page.request.put('/api/config', { headers, data: before });
  expect(r.ok()).toBe(true);
});

// Colours, suggestions, the formatter and the conversion all come from the daemon.
// Version 2 itself can be chosen only where version 2.1 is not offered.
test.describe('version 2 of the rules', () => {
test.beforeEach(({ request }) => request.post('/harness/offer?on=0'));
test.afterEach(({ request }) => request.post('/harness/offer?on=1'));
test('A policy and a rule list change to version 2 of the rules and back', async ({ page }) => {
  await open(page);
  await go(page, 'Policies');
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  const rules = page.locator('#snake textarea.redit-ta >> nth=0'), sites = page.locator('#pol-mitm-rules'), version = page.locator('#snake [data-version]');
  const pick = async (name) => { await version.click(); await page.getByRole('option', { name }).click(); };
  await page.locator('#mitm-card summary').first().click();
  await rules.fill('a.example\ndrop:ads.example\nasn:13335');
  await sites.fill('shop.example\ndrop:shop.example/ads');
  await pick('Version 2 (Hiss)');
  await expect(rules).toHaveValue('@rules 2\na.example\nads.example -> drop\nAS13335\n');
  await expect(sites).toHaveValue('@rules 2\nshop.example\nshop.example/ads -> drop\n');
  const row = (n) => page.locator('#snake .redit-hl >> nth=0').locator('div').nth(n);
  await expect(row(2).locator('.t-drop')).toHaveText('drop');
  await expect(page.locator('#snake .redit-status >> nth=0')).toContainText('valid');
  // A mistake, a suggestion and the formatter.
  await rules.press('Control+End');
  await rules.pressSequentially('b.example and port == 1');
  await expect(page.locator('#snake .redit-hl >> nth=0').locator('.l-err')).toHaveCount(1);
  await rules.fill('@rules 2\nconst ads = ~ads\n');
  await rules.press('Control+End');
  await rules.pressSequentially('$a');
  await expect(page.locator('#snake .sg-pop .sg-text').first()).toHaveText('$ads');
  await rules.press('Enter');
  await rules.pressSequentially('->drop');
  await page.getByRole('button', { name: 'Tidy' }).first().click();
  await expect(rules).toHaveValue('@rules 2\nconst ads = ~ads\n$ads -> drop\n');
  await page.getByRole('button', { name: 'Update policy' }).click();
  await expect(page.locator('#snake table tr').nth(1)).toContainText('2 domain rules');
  // Back: only after a question, as nothing converts version 2.
  await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
  await expect(version).toContainText('Version 2');
  await pick('Version 1');
  await page.getByRole('button', { name: 'Use version 1' }).click();
  await expect(rules).toHaveValue('');
  await expect(version).toContainText('Version 1');
  // A rule that version 2 does not have is told before anything changes.
  await rules.fill('a.example\ndrop[ttl=-1;set=0]:a.example');
  await pick('Version 2 (Hiss)');
  const box = page.locator('.dlg');
  await expect(box).toContainText('only a comment stays');
  await box.getByRole('button', { name: 'Cancel' }).click();
  await expect(rules).toHaveValue('a.example\ndrop[ttl=-1;set=0]:a.example');

  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await page.locator('.dlg').getByRole('button').last().click();
  await go(page, 'Rule lists');
  await page.getByRole('button', { name: '+ New list' }).click();
  await rules.fill('# snake rules v1\n@name Hiss list\na.example\n');
  await pick('Version 2 (Hiss)');
  await expect(rules).toHaveValue('@rules 2\n# @name Hiss list\n\na.example\n');
  await rules.press('ControlOrMeta+s');
  await expect(page.locator('#snake .toast')).toContainText('Saved rule list Hiss list');
  await page.getByRole('button', { name: 'Back' }).click();
  await expect(page.locator('#snake table')).toContainText('version 2');
  await page.locator('#snake table tr', { hasText: 'Hiss list' }).getByRole('button', { name: 'Delete' }).click();
  await page.locator('.dlg').getByRole('button', { name: 'Delete' }).click();
  await expect(page.locator('#snake')).not.toContainText('Hiss list');
});
});

test.describe('version 2.1 of the rules', () => {
  const headers = { Authorization: 'Bearer ' + TOKEN };
  let before;
  const settings = async (request) => (await request.get('/api/settings', { headers })).json();
  const save = async (request, policies) => {
    const r = await request.put('/api/settings', { headers, data: { ...await settings(request), policies } });
    expect(r.ok(), await r.text()).toBe(true);
  };
  const list = async (request, name, text) => expect((await request.put('/api/lists/' + name + '?new=1', { headers, data: { text } })).ok()).toBe(true);
  test.beforeEach(async ({ request }) => {
    before = (await settings(request)).policies;
  });
  test.afterEach(async ({ request }) => {
    await request.post('/harness/offer?on=1');
    await save(request, before);
    for (const l of (await settings(request)).rule_lists || []) if (/^M21/.test(l.name)) await request.delete('/api/lists/' + l.name, { headers });
  });
  const edit = async (page) => { await open(page); await go(page, 'Policies'); await page.getByRole('button', { name: 'Edit', exact: true }).first().click(); };
  const rulesOf = (page) => page.locator('#snake textarea.redit-ta').first();
  const pick = async (page, name) => { await page.locator('#snake [data-version]').click(); await page.getByRole('option', { name }).click(); };
  const shot = async (page, name) => { if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/21-' + name + '.png', fullPage: true }); };

  test('from version 2.2 on the text names the rule lists, and an app block is off', async ({ page, request }) => {
    await list(request, 'M21a', '@rules 2.1\n# @name M21a\na.example\n');
    await list(request, 'M21b', '# snake rules v1\n@name M21b\nb.example\n');
    await edit(page);
    const rules = rulesOf(page), box = (name) => page.locator('[data-group="pol-rules"]').getByRole('checkbox', { name });
    await rules.fill('@rules 2.2\n@place app {\n  app("Slack")\n}\nuse list "M21a"\n');
    await expect(box(/M21a/)).toBeChecked();
    await expect(page.locator('#snake .redit-issue').first()).toContainText('this block is off on a router');
    await box(/M21b/).click();
    await expect(rules).toHaveValue('@rules 2.2\n@place app {\n  app("Slack")\n}\nuse list "M21a"\nuse list "M21b"\n');
    await box(/M21a/).click();
    await expect(rules).toHaveValue('@rules 2.2\n@place app {\n  app("Slack")\n}\nuse list "M21b"\n');
    await expect(box(/M21a/)).not.toBeChecked();
    await shot(page, 'lists-22');
    await page.getByRole('button', { name: 'Update policy' }).click();
    await page.getByRole('button', { name: /^Save & apply/ }).first().click();
    await expect.poll(async () => (await settings(request)).policies[0].lists).toEqual(['M21b']);
  });

  test('can be switched off, and is shown where the rules are in it', async ({ page, request }) => {
    await request.post('/harness/offer?on=0');
    await edit(page);
    await page.locator('#snake [data-version]').click();
    await expect(page.getByRole('option')).toHaveText(['Version 1', 'Version 2 (Hiss)']);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();
    await go(page, 'Extensions');
    await page.getByRole('button', { name: '+ New extension' }).click();
    await page.getByLabel('Begin with').click();
    await expect(page.getByRole('option')).toHaveCount(4);

    await save(request, [{ ...before[0], domains: ['@rules 2.1', 'a.example', '@place mitm {', '  a.example', '}'], asns: [], cidrs: [], mitm: [] }, ...before.slice(1)]);
    await page.reload();
    await go(page, 'Policies');
    await expect(page.locator('#snake table tr').nth(1)).toContainText('1 domain rules');
    await expect(page.locator('#snake table tr').nth(1)).toContainText('MITM: 1 listed');
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await expect(page.locator('#snake [data-version]')).toContainText('Version 2.1');
    await expect(page.locator('#mitm-card')).toHaveCount(0);
  });

  test('has the rules and the MITM rules in one text', async ({ page }) => {
    const problems = watch(page);
    await edit(page);
    const rules = rulesOf(page);
    await page.locator('#mitm-card summary').first().click();
    await rules.fill('a.example\ndrop:ads.example');
    await page.locator('#pol-mitm-rules').fill('shop.example\ndrop:shop.example/ads');
    await pick(page, 'Version 2.2');
    const box = page.locator('.dlg');
    await box.getByRole('button', { name: 'Use version 2.2' }).click();
    await expect(rules).toHaveValue(/^@rules 2\.2\n[^]*ads\.example -> drop[^]*@place mitm \{\n[^]*shop\.example\/ads -> drop\n\}\n$/);
    await expect(page.locator('#mitm-card')).toHaveCount(0);
    await expect(page.locator('#pol-opens')).toHaveText('Opens HTTPS: 2 rules');
    await expect(page.locator('#pol-mitm-auto')).toBeVisible();
    await shot(page, 'one');
    await page.getByLabel('test a name against these rules').first().fill('shop.example');
    await expect(page.locator('#snake')).toContainText('HTTPS opened by');

    // Pasted rules with a first line of their own go in without it.
    await rules.press('Control+End');
    const paste = (t) => rules.evaluate((e, text) => { const d = new DataTransfer(); d.setData('text/plain', text); e.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); }, t);
    await paste('@rules 2.1\n@place mitm\nb.example');
    await expect(rules).toHaveValue(/\}\n@place mitm \{\nb\.example\n\}$/);
    await expect(page.locator('#pol-opens')).toHaveText('Opens HTTPS: 3 rules');
    // Back to version 1 as it was, and here again.
    await pick(page, 'Version 1');
    await page.locator('.dlg').getByRole('button', { name: 'Use version 1' }).click();
    await expect(rules).toHaveValue('a.example\ndrop:ads.example');
    await expect(page.locator('#pol-mitm-rules')).toHaveValue('shop.example\ndrop:shop.example/ads');
    await pick(page, 'Version 2.2');
    await box.getByRole('button', { name: 'Use version 2.2' }).click();
    await expect(page.locator('#pol-opens')).toHaveText('Opens HTTPS: 2 rules');
    await page.getByRole('button', { name: 'Update policy' }).click();
    const row = page.locator('#snake table tr').nth(1);
    await expect(row).toContainText('2 domain rules');
    await expect(row).toContainText('MITM: 2 listed');
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(page.locator('#snake .toast')).toContainText('Saved and applied');
    expect(problems).toEqual([]);
  });

  test('changes to version 2.2 with its rule lists in the text, and back', async ({ page, request }) => {
    await list(request, 'M21a', '@rules 2.1\n# @name M21a\nlisted.example\n');
    await save(request, [{ ...before[0], domains: ['@rules 2.1', 'a.example', 'ads.example -> drop'], asns: [], cidrs: [], mitm: [], lists: ['M21a'] }, ...before.slice(1)]);
    await edit(page);
    const rules = rulesOf(page), box = page.locator('.dlg'), tick = page.locator('[data-group="pol-rules"]').getByRole('checkbox', { name: /M21a/ });
    await expect(page.locator('#snake')).toContainText('Rules in version 2.1');
    await page.locator('#snake [data-version]').click();
    await expect(page.getByRole('option')).toHaveText(['Version 1', 'Version 2.1 (Hiss)', 'Version 2.2 (Hiss)']);
    await page.keyboard.press('Escape');
    await pick(page, 'Version 2.2');
    await expect(box).toContainText('Change to version 2.2?');
    await expect(box).toContainText('drop(cut: false)');
    await shot(page, 'to-22');
    await box.getByRole('button', { name: 'Use version 2.2' }).click();
    await expect(rules).toHaveValue(/^@rules 2\.2\na\.example\nads\.example -> drop\nuse list "M21a"\n$/);
    await expect(page.locator('#snake')).toContainText('Rules in version 2.2');
    await expect(tick).toBeChecked();
    await tick.click();
    await expect(rules).not.toHaveValue(/use list/);
    await pick(page, 'Version 2.1');
    await expect(box).toContainText('What you wrote in version 2.2 is gone.');
    await box.getByRole('button', { name: 'Use version 2.1' }).click();
    await expect(rules).toHaveValue('@rules 2.1\na.example\nads.example -> drop');
    await expect(tick).toBeChecked();
    // Typed by hand, the version takes the ticked lists into the text. An older one gives them back.
    await rules.fill('@rules 2.2\na.example');
    await expect(rules).toHaveValue('@rules 2.2\na.example\nuse list "M21a"\n');
    await expect(tick).toBeChecked();
    // A file in place of the rules leaves the lists.
    const file = page.waitForEvent('filechooser');
    await page.getByRole('button', { name: 'Import file…' }).click();
    await (await file).setFiles({ name: 'r.txt', mimeType: 'text/plain', buffer: Buffer.from('b.example\n') });
    await expect(rules).toHaveValue('@rules 2.2\nb.example\nuse list "M21a"\n');
    await expect(tick).toBeChecked();
    // MITM rules that still stand beside a typed version go into the text.
    await pick(page, 'Version 1');
    await box.getByRole('button', { name: 'Use version 1' }).click();
    await page.locator('#mitm-card summary').first().click();
    await page.locator('#pol-mitm-rules').fill('b.example');
    await rules.fill('@rules 2.1\na.example');
    await pick(page, 'Version 2.2');
    await expect(rules).toHaveValue(/^@rules 2\.2\na\.example\n\n@place mitm \{\n  b\.example\n\}\n/);
    // What the change cannot keep stays as it is.
    const needs = page.waitForResponse((r) => r.url().endsWith('/api/mitm/needs') && r.status() === 400);
    await rules.fill('@rules 2.1\n)');
    await pick(page, 'Version 2.2');
    await expect(box).toContainText('These rules stay in their version');
    await box.getByRole('button', { name: 'OK' }).click();
    await expect(rules).toHaveValue('@rules 2.1\n)');
    // The router says that this is wrong when the page asks what needs interception.
    await needs;
    expect(problems.filter((p) => !p.includes('/api/mitm/needs'))).toEqual([]);
    problems.length = 0;
  });

  test('shows a policy in version 2 as one text, and saves it so only when it changed', async ({ page, request }) => {
    await save(request, [{ ...before[0], domains: ['@rules 2', 'a.example'], asns: [], cidrs: [], mitm: ['@rules 2', 'a.example/x -> drop'] }, ...before.slice(1)]);
    await edit(page);
    const rules = rulesOf(page);
    await expect(rules).toHaveValue(/@place mitm \{/);
    await expect(page.locator('#pol-came')).toContainText('This policy is saved in version 2.');
    await shot(page, 'came');
    // Nothing was changed, so nothing is asked.
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(page.locator('#snake [data-version]')).toHaveCount(0);
    const sent = async () => {
      const put = page.waitForResponse((r) => r.request().method() === 'PUT' && r.url().endsWith('/api/settings'));
      await page.getByRole('button', { name: 'Save & apply' }).click();
      await put;
      await expect(page.getByRole('button', { name: 'Save & apply' })).toBeHidden();
      return (await settings(request)).policies[0];
    };
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await expect(rules).toHaveValue(/@place mitm \{/);
    await page.getByRole('button', { name: 'Update policy' }).click();
    let p = await sent();
    expect([p.domains, p.mitm]).toEqual([['@rules 2', 'a.example'], ['@rules 2', 'a.example/x -> drop']]);
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await expect(rules).toHaveValue(/@place mitm \{/);
    await rules.press('Control+End');
    await rules.pressSequentially('b.example');
    await page.getByRole('button', { name: 'Update policy' }).click();
    p = await sent();
    expect(p.domains[0]).toBe('@rules 2.1');
    expect(p.domains).toContain('b.example');
    expect(p.mitm || []).toEqual([]);
  });

  test('asks each policy before the MITM rules of a rule list count', async ({ page, request }) => {
    await list(request, 'M21', '@rules 2.1\n# @name M21\nlisted.example\n@place mitm {\nlisted.example/x -> drop\n}\n');
    await save(request, [{ ...before[0], domains: ['@rules 2.1', 'a.example'], asns: [], cidrs: [], mitm: [], lists: ['M21'] }, ...before.slice(1)]);
    await open(page);
    await go(page, 'Policies');
    const row = page.locator('#snake table tr').nth(1), box = page.locator('.dlg');
    await expect(row.locator('[data-waits]')).toContainText('The MITM rules of the list M21 wait for your yes');
    await row.getByRole('button', { name: 'Review…' }).click();
    await expect(box).toContainText('listed.example/x -> drop');
    await shot(page, 'ask');
    await box.getByRole('button', { name: 'Not now' }).click();
    await expect(row.locator('[data-waits]')).toBeVisible();

    // In the editor: with the policy, and only when that is saved.
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    const asks = page.locator('#pol-list-mitm');
    await asks.getByRole('button', { name: 'Review…' }).click();
    await box.getByRole('button', { name: 'Use them' }).click();
    await expect(asks).toContainText('are used in this policy');
    // Other sites of the policy itself change nothing about the yes.
    await rulesOf(page).fill('@rules 2.1\na.example\nc.example');
    await expect(page.locator('#snake .redit-status').first()).toContainText('2 ');
    await expect(asks).toContainText('are used in this policy');
    await shot(page, 'yes');
    await page.getByRole('button', { name: 'Update policy' }).click();
    await expect(row.locator('[data-waits]')).toHaveCount(0);
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(page.locator('#snake .toast')).toContainText('Saved and applied');
    await expect(row).toContainText('MITM: 1 listed');
    expect((await settings(request)).policies[0].platform.mitm_agreed).toHaveLength(1);

    // Another text of the list asks again, at once.
    await go(page, 'Rule lists');
    await page.locator('#snake table tr', { hasText: 'M21' }).first().getByRole('button', { name: 'Edit' }).click();
    await rulesOf(page).fill('@rules 2.1\n# @name M21\n@place mitm {\nlisted.example/y -> drop\n}\n');
    await rulesOf(page).press('ControlOrMeta+s');
    await expect(box).toContainText('listed.example/y -> drop');
    await box.getByRole('button', { name: 'Use them' }).click();
    await expect(page.locator('#snake .toast', { hasText: 'The MITM rules of M21 are used now' })).toBeVisible();
    await page.getByRole('button', { name: 'Back' }).click();
    await expect(page.locator('#snake [data-waits]')).toHaveCount(0);

    // And the yes can be taken back.
    await go(page, 'Policies');
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await asks.getByRole('button', { name: 'Do not use them' }).click();
    await expect(asks).toContainText('are not used until you say yes');
    await page.getByRole('button', { name: 'Update policy' }).click();
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(row.locator('[data-waits]')).toBeVisible();
  });

  test('keeps what is not saved yet: MITM rules, rule lists and the version', async ({ page, request }) => {
    for (const n of ['M21', 'M21b']) await list(request, n, '@rules 2.1\n# @name ' + n + '\n' + n + '.example\n@place mitm {\n' + n + '.example/x -> drop\n}\n');
    await save(request, [{ ...before[0], domains: ['@rules 2', 'a.example'], asns: [], cidrs: [], mitm: ['@rules 2', 'a.example/x -> drop'], lists: ['M21'] }, ...before.slice(1)]);
    // The single text comes only after "Update policy" was pressed.
    await page.route('**/api/rulefile/convert', async (route) => { await new Promise((r) => setTimeout(r, 600)); await route.continue(); });
    await edit(page);
    await page.route('**/api/rulefile/parse', async (route) => { await new Promise((r) => setTimeout(r, 1000)); await route.continue(); });
    await page.getByRole('button', { name: 'Update policy' }).click();
    const row = page.locator('#snake table tr').nth(1), box = page.locator('.dlg');
    await expect(row).toContainText('MITM: 1 listed');
    await page.unrouteAll({ behavior: 'ignoreErrors' });

    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await expect(page.locator('#pol-came')).toBeVisible();
    await page.getByRole('checkbox', { name: /^M21b/ }).check();
    await rulesOf(page).fill('@rules 2.1\n'); // rule lists alone
    await page.getByRole('button', { name: 'Update policy' }).click();
    await row.locator('[data-waits=M21]').getByRole('button', { name: 'Review…' }).click();
    await box.getByRole('button', { name: 'Use them' }).click();
    await expect(row.locator('[data-waits=M21]')).toHaveCount(0);
    await expect(row).toContainText('lists: M21, M21b');
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(page.locator('#snake .toast', { hasText: 'Saved and applied' })).toBeVisible();
    const p = (await settings(request)).policies[0];
    expect([p.domains, p.lists]).toEqual([['@rules 2.1'], ['M21', 'M21b']]);
  });

  test('has a beginning for an extension with a function', async ({ page, request }) => {
    await open(page);
    await go(page, 'Extensions');
    await page.getByRole('button', { name: '+ New extension' }).click();
    await page.getByLabel('Begin with').click();
    await page.getByRole('option', { name: 'Functions for rules' }).click();
    await expect(page.getByLabel('The code')).toHaveValue(/@function is_late/);
    await expect(page.locator('#snake')).toContainText('The code runs. It has: is_late.');
    await shot(page, 'extension');
    await page.getByLabel('Name', { exact: true }).fill('Late');
    await page.getByRole('button', { name: 'Save & apply' }).click();
    await expect(page.locator('[data-extension=Late]')).toBeVisible();
    // Its rules, as the code tells them, are right.
    const r = await request.post('/api/rulefile/parse', { headers, data: { text: '@rules 2.1\n@place mitm {\n  use is_late from extension "Late"\n  games.example and is_late(22) -> drop\n}' } });
    expect((await r.json()).errors).toEqual([]);
    await request.delete('/api/extensions/Late', { headers });
  });
});
