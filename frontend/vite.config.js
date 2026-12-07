import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Where the dev/preview servers forward /api. Override with AEGIS_API_TARGET if the backend isn't on :8000.
const api = {
  '/api': {
    target: process.env.AEGIS_API_TARGET || 'http://127.0.0.1:8000',
    changeOrigin: true,
  },
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: api },
  // `npm run preview` serves the production build (service worker enabled) against the same API.
  preview: { port: 4173, proxy: api },
})
