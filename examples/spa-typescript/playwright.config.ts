import { defineConfig } from '@playwright/test';

// End-to-end test against a REAL Identra (see README, "Teste de ponta a ponta"). It starts the SPA
// and the example API (../go-resource-server) and logs in with E2E_EMAIL / E2E_PASSWORD.
export default defineConfig({
	testDir: 'e2e',
	timeout: 60_000,
	use: { baseURL: 'https://localhost:5173', ignoreHTTPSErrors: true },
	webServer: [
		{ command: 'npm run dev', url: 'https://localhost:5173', ignoreHTTPSErrors: true, reuseExistingServer: true },
		{ command: 'go run .', cwd: '../go-resource-server', url: 'http://localhost:8090/api/me', reuseExistingServer: true },
	],
});
