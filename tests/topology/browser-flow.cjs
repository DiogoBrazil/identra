// Real-browser flow through the Caddy topology (make topology-browser). Certificate verification
// stays on: the browser trusts the Caddy local root only through an NSS database in a temporary
// HOME. No --ignore-certificate-errors and no ignoreHTTPSErrors.
//
// Requires playwright-core (PLAYWRIGHT_CORE, a path to the package; it is not a dependency of
// this repository) and a Chromium binary (CHROMIUM). Covers: TLS refused without the root,
// login, consent, authorization code with DPoP and the use_dpop_nonce challenge, calls to the
// reference API with DPoP, automatic refresh (WAIT_REFRESH=1, about 4 minutes) and logout.
const { chromium } = require(process.env.PLAYWRIGHT_CORE);

const CHROMIUM = process.env.CHROMIUM;
const HOME = process.env.BROWSER_HOME;
const EMPTY_HOME = process.env.BROWSER_EMPTY_HOME;
const EMAIL = process.env.TOPOLOGY_LOGIN_EMAIL;
const PASSWORD = process.env.TOPOLOGY_LOGIN_PASSWORD;
const WAIT_REFRESH = process.env.WAIT_REFRESH === '1';
const portal = 'https://portal.identra.test:8443';

function log(...a) { console.log(new Date().toISOString(), ...a); }

(async () => {
  const browser = await chromium.launch({
    executablePath: CHROMIUM,
    env: { ...process.env, HOME },
    args: ['--host-resolver-rules=MAP *.identra.test 127.0.0.1'],
  });
  const context = await browser.newContext();
  const page = await context.newPage();
  const tokenCalls = [];
  const apiCalls = [];
  page.on('request', (req) => {
    const u = new URL(req.url());
    if (u.pathname.endsWith('/token') && req.method() === 'POST') {
      const grant = new URLSearchParams(req.postData() || '').get('grant_type');
      tokenCalls.push({ grant, dpop: !!req.headers()['dpop'] });
    }
  });
  page.on('response', async (res) => {
    const u = new URL(res.url());
    if (u.pathname.endsWith('/token') && res.request().method() === 'POST') {
      const last = tokenCalls[tokenCalls.length - 1];
      last.status = res.status();
      last.nonceChallenge = !!res.headers()['dpop-nonce'];
      try { const b = await res.json(); last.token_type = b.token_type; last.has_refresh = !!b.refresh_token; last.error = b.error; } catch {}
    }
    if (u.host.startsWith('api.identra.test') && res.request().method() !== 'OPTIONS') {
      apiCalls.push({ method: res.request().method(), path: u.pathname, status: res.status(), auth: (res.request().headers()['authorization'] || '').split(' ')[0] });
    }
  });

  // 1. A context without the trusted root must fail TLS (sanity check of the trust setup).
  const bare = await chromium.launch({
    executablePath: CHROMIUM,
    env: { ...process.env, HOME: EMPTY_HOME },
    args: ['--host-resolver-rules=MAP *.identra.test 127.0.0.1'],
  });
  const barePage = await bare.newPage();
  const bareErr = await barePage.goto(portal + '/login').then(() => null, (e) => e.message.split('\n')[0]);
  log('without the Caddy root:', bareErr);
  if (!bareErr || !/CERT|certificate/i.test(bareErr)) throw new Error('browser without trusted root reached the portal');
  await bare.close();

  // 2. Login: portal -> Identra hosted login -> consent -> callback.
  await page.goto(portal + '/login');
  await page.getByRole('button', { name: /Fazer login com Identra/ }).click();
  await page.waitForURL(/sso\.identra\.test:8443\/realms\/.*\/(login|authorize)/);
  log('login page:', new URL(page.url()).pathname);
  await page.fill('#identifier', EMAIL);
  await page.fill('#password', PASSWORD);
  await page.click('form[action$="/login"] button[type=submit]');
  await page.waitForURL((u) => u.host.startsWith('portal.') || u.pathname.endsWith('/consent') || u.search.includes('auth_request_id'), { timeout: 15000 });
  if (await page.locator('button[name=decision][value=allow]').count()) {
    log('consent page shown');
    await page.click('button[name=decision][value=allow]');
  }
  await page.waitForURL(portal + '/home', { timeout: 15000 });
  await page.getByRole('heading', { name: /Olá/ }).waitFor();
  log('logged in:', await page.getByRole('heading', { name: /Olá/ }).innerText());

  // 3. API calls with DPoP (the API validates the token and calls Identra's management API).
  await page.getByRole('button', { name: 'Criar usuário local' }).click();
  await page.locator('.alert').first().waitFor();
  log('create:', await page.locator('.alert').first().innerText());
  await page.getByRole('button', { name: 'Listar usuários locais' }).click();
  await page.getByRole('heading', { name: /Usuários locais/ }).waitFor();
  log('list:', (await page.locator('table tbody tr').first().innerText()).replace(/\s+/g, ' '));

  // 4. Refresh: oidc-client-ts renews about 60 s before the 300 s access token expires.
  if (WAIT_REFRESH) {
    log('waiting for the automatic refresh...');
    const deadline = Date.now() + 300_000;
    while (!tokenCalls.some((c) => c.grant === 'refresh_token' && c.status === 200) && Date.now() < deadline) {
      await page.waitForTimeout(5000);
    }
    await page.getByRole('button', { name: 'Listar usuários locais' }).click();
    await page.waitForTimeout(1500);
  }

  // 5. Logout.
  await page.getByRole('button', { name: 'Sair' }).click();
  await page.waitForURL((u) => u.pathname.endsWith('/login') || u.pathname.includes('/logout'), { timeout: 15000 });
  if (await page.locator('form button[type=submit]').count() && page.url().includes('/logout')) {
    await page.locator('form button[type=submit]').first().click();
    await page.waitForURL(portal + '/login', { timeout: 15000 });
  }
  log('after logout:', page.url());

  console.log(JSON.stringify({ tokenCalls, apiCalls }, null, 1));
  const refreshed = tokenCalls.filter((c) => c.grant === 'refresh_token' && c.status === 200);
  // 409 user_already_exists is the expected answer when the flow runs again for the same user.
  const failed = apiCalls.filter((c) => c.status >= 400 && !(c.method === 'POST' && c.status === 409));
  if (failed.length) throw new Error('API calls failed: ' + JSON.stringify(failed));
  if (WAIT_REFRESH && !refreshed.length) throw new Error('no successful refresh_token grant');
  if (tokenCalls.some((c) => c.status === 200 && c.token_type !== 'DPoP')) throw new Error('non-DPoP token issued');
  await browser.close();
  log('OK');
})().catch((e) => { console.error('FAIL', e); process.exit(1); });
