import basicSsl from '@vitejs/plugin-basic-ssl';
import { defineConfig } from 'vite';

// Identra only redirects to HTTPS URIs, also on localhost, so the dev server uses TLS with a
// self-signed certificate (accept it once in the browser, or use mkcert for a trusted one).
// The SPA must be served from the exact origin registered in Identra ("Origens permitidas (CORS)"
// and the redirect URIs): https://localhost:5173.
export default defineConfig({
	plugins: [basicSsl()],
	server: { port: 5173, strictPort: true, host: 'localhost' },
	preview: { port: 5173, strictPort: true, host: 'localhost' },
});
