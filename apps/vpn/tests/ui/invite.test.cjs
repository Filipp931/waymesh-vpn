const {test} = require('node:test');
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const {spawn,execFileSync} = require('node:child_process');
const {copyFileSync,mkdtempSync,rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join,resolve} = require('node:path');
const {once} = require('node:events');
const {createInterface} = require('node:readline');

test('device enrollment, signed retries and profile refresh against the embedded console', async t => {
 const work = mkdtempSync(join(tmpdir(), 'waymesh-device-'));
 const suffix = process.platform === 'win32' ? '.exe' : '';
 const bin = join(work, 'vpn' + suffix), dir = join(work, 'data');
 const password = crypto.randomUUID();
 let server, browser;
 t.after(async () => {
  await browser?.close();
  if (server && server.exitCode === null) {
   const closed = once(server, 'close');
   server.kill();
   await closed;
  }
  rmSync(work, {force:true, recursive:true});
 });
 copyFileSync(process.env.WAYMESH_BIN || resolve(__dirname, '../../../../target/debug/vpn' + suffix), bin);
 execFileSync(bin, ['init','--stdin','--data-dir',dir], {input:password, windowsHide:true});
 server = spawn(bin, ['serve','--port','0','--data-dir',dir], {windowsHide:true});
 const lines = createInterface({input:server.stdout});
 const [ready] = await once(lines, 'line', {signal:AbortSignal.timeout(15000)});
 const origin = new URL(ready.split(' ').at(-1)).origin;
 browser = await chromium.launch({channel:process.env.WAYMESH_BROWSER || undefined, headless:true});

 let bearer;
 async function owner(path, body) {
  const headers = {'Content-Type':'application/json'};
  if (bearer) headers.Authorization = 'Bearer ' + bearer;
  const response = await fetch(origin + '/api/' + path, {
   method:body ? 'POST' : 'GET', body:JSON.stringify(body), headers, redirect:'error'
  });
  assert.equal(response.status, 200, path);
  return response.json();
 }
 bearer = (await owner('login', {password})).token;
 const {policy} = await owner('state');
 const policy_group = policy.groups[0].id;
 const group = await owner('groups', {name:'Test group', policy_group});
 const person = await owner('people', {name:'Test person', group_id:group.id});
 const invite = () => owner('invites', {person_id:person.id, ttl_secs:600});
 const link = await invite();
 const page = await browser.newPage({locale:'en-US', viewport:{width:360,height:740}});
 page.setDefaultTimeout(7000);
 const heading = name => page.getByRole('heading', {name, exact:true}).waitFor();
 const click = name => page.getByRole('button', {name, exact:true}).click();
 const openInvite = token => page.evaluate(value => { location.hash = 'invite=' + value }, token);
 const fits = async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

 let browserError = false, guestCredential = false, lostReply = false, claims = 0;
 page.on('pageerror', () => { browserError = true });
 await page.route(/\/api\/(preview|claim|profile)$/, async route => {
  const req = route.request(), headers = await req.allHeaders();
  if (headers.authorization || headers.cookie) guestCredential = true;
  if (req.url().endsWith('/claim') && ++claims === 1) {
   // Deliver the request, drop only the reply. A retry must reuse the signed claim.
   const response = await route.fetch();
   lostReply = response.status() === 200;
   return route.abort();
  }
  return route.continue();
 });

 // Navigate from an authenticated document to exercise the guest credential boundary.
 await page.goto(origin);
 await page.locator('[name=password]').fill(password);
 await click('Sign in');
 await page.locator('nav').waitFor();
 await page.context().addCookies([{url:origin, name:'test', value:'omitted'}]);
 await openInvite(link.token);
 await heading('Request device access');
 assert.ok(page.url() === origin + '/#device');
 assert.ok(!((await page.content()).includes(link.token)));
 assert.equal((await owner('state')).devices.length, 0);
 await fits();
 const model = 'Телефон <b>Тест</b>';
 await page.locator('[name=model]').fill(model);
 await click('RU');
 await heading('Запрос доступа');
 await fits();
 await click('EN');
 assert.equal(await page.locator('[name=model]').inputValue(), model);
 await page.locator('[name=os]').fill('я'.repeat(65));
 await click('Request access');
 await page.getByRole('alert').getByText(/UTF-8/).waitFor();
 assert.equal(claims, 0);
 await page.locator('[name=os]').fill('Android 15');
 await click('Request access');
 await heading('Server unavailable');
 assert.ok(lostReply);
 await click('Try again');
 await heading('Awaiting approval');
 assert.equal(claims, 2);
 const records = (await owner('state')).devices;
 assert.equal(records.length, 1);
 const [device] = records;
 assert.equal(device.model, model);
 assert.equal(device.status, 'pending');
 const deviceId = page.getByText('Device ID · ' + device.id, {exact:true});
 assert.equal(await deviceId.isVisible(), false);
 await page.getByText('Device details', {exact:true}).click();
 await deviceId.waitFor();
 const saved = await page.evaluate(async () => {
  const db = await new Promise(resolve => {
   const open = indexedDB.open('waymesh-devices');
   open.onsuccess = () => resolve(open.result);
  });
  const result = await new Promise(resolve => {
   const req = db.transaction('devices').objectStore('devices').getAll();
   req.onsuccess = () => resolve(req.result);
  });
  db.close();
  const [{privateKey}] = result;
  return {count:result.length, fields:Object.keys(result[0]).sort(), exportable:privateKey.extractable,
   algorithm:privateKey.algorithm.name, webStorage:localStorage.length + sessionStorage.length};
 });
 assert.deepEqual(saved, {count:1, fields:['id','model','os','privateKey','saved'],
  exportable:false, algorithm:'Ed25519', webStorage:0});

 await page.reload();
 await heading('Awaiting approval');
 await owner('devices/approve', {device_id:device.id});
 await click('Refresh status');
 await heading('Device approved');
 await page.getByText(policy_group, {exact:true}).waitFor();
 await page.getByText(/does not start a VPN tunnel/).waitFor();
 await fits();
 await openInvite(link.token);
 await heading('Invitation unavailable');
 await click('Check this device');
 await heading('Device approved');
 await owner('devices/revoke', {device_id:device.id});
 await click('Refresh status');
 await heading('Access denied');
 assert.equal(await page.getByText(policy_group, {exact:true}).count(), 0);

 const second = await invite();
 await openInvite(second.token);
 await heading('Request device access');
 await page.locator('[name=model]').fill('Laptop');
 await page.locator('[name=os]').fill('Linux');
 await click('Request access');
 await heading('Awaiting approval');
 const pending = (await owner('state')).devices.find(item => item.status === 'pending');
 await owner('devices/reject', {device_id:pending.id});
 await page.reload();
 await heading('Access denied');
 assert.equal(await page.locator('#device-picker option').count(), 2);
 assert.equal(browserError, false);
 assert.equal(guestCredential, false);
});
