import { defineConfig } from 'vite';

// During development the SPA runs on :5173 and forwards API calls to the gateway.
export default defineConfig({
  server: { port: 5173, proxy: { '/api': 'http://localhost:8080' } },
  build: { outDir: 'dist', emptyOutDir: true },
});
