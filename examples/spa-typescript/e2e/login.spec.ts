import { expect, test } from '@playwright/test';

const email = process.env.E2E_EMAIL;
const password = process.env.E2E_PASSWORD;

test.skip(!email || !password, 'set E2E_EMAIL and E2E_PASSWORD (a user of the domain configured in .env)');

test('login, call the API, renew the token and log out', async ({ page }) => {
	const tokenResponses: number[] = [];
	page.on('response', (r) => {
		if (r.url().endsWith('/token')) tokenResponses.push(r.status());
	});

	await page.goto('/');
	await page.getByRole('button', { name: 'Entrar' }).click();

	// The browser goes to Identra (/authorize). The SSO session may skip the login page.
	await page.waitForURL(/\/realms\/[^/]+\/(login|consent)|\/callback/);
	if (page.url().includes('/login')) {
		await page.locator('input[name=identifier]').fill(email!);
		await page.locator('input[name=password]').fill(password!);
		await page.getByRole('button', { name: 'Entrar' }).click();
		await page.waitForURL(/\/consent|localhost:5173\/$/);
	}
	if (page.url().includes('/consent')) {
		await page.getByRole('button', { name: 'Autorizar' }).click();
	}

	// Back in the SPA: code exchanged (first /token answers 400 use_dpop_nonce, the retry 200).
	await expect(page.locator('#userinfo')).toContainText(email!);
	expect(tokenResponses).toEqual([400, 200]);

	// The API accepts the DPoP-bound token.
	await page.getByRole('button', { name: /Chamar a API/ }).click();
	await expect(page.locator('#api')).toContainText('"user_id"');

	// Expire the access token locally: the next call renews it with the refresh token.
	await page.evaluate(() => {
		const s = JSON.parse(sessionStorage.getItem('identra.session')!);
		s.expiresAt = Date.now();
		sessionStorage.setItem('identra.session', JSON.stringify(s));
	});
	await page.getByRole('button', { name: /Chamar a API/ }).click();
	await expect.poll(() => tokenResponses.length).toBe(3);
	expect(tokenResponses[2]).toBe(200); // the nonce from the first exchange is reused

	// Logout: revoke, end the SSO session and come back.
	await page.getByRole('button', { name: 'Sair' }).click();
	await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible();
	expect(await page.evaluate(() => sessionStorage.length)).toBe(0);

	// The SSO session ended: a new login shows the login page again.
	await page.getByRole('button', { name: 'Entrar' }).click();
	await page.waitForURL(/\/realms\/[^/]+\/login/);
});
