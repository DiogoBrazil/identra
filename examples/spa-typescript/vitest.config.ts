import { defineConfig } from 'vitest/config';

// Offline tests: fixed, fictitious configuration (the .env file is not needed).
export default defineConfig({
	test: {
		include: ['test/**/*.test.ts'],
		environment: 'node',
		env: {
			VITE_IDENTRA_ISSUER: 'https://sso.example.com/realms/acme',
			VITE_IDENTRA_CLIENT_ID: 'acme-web',
			VITE_IDENTRA_REDIRECT_URI: 'https://app.example.com/callback',
			VITE_API_BASE_URL: 'https://api.example.com',
		},
	},
});
