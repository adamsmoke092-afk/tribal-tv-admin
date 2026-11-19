import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// VITE_BASE_PATH is only needed when the site is served from a sub-path. It
// defaults to '/', which is correct for Cloudflare and your own server. Nothing
// currently sets it: it existed for GitHub Pages project sites, which are no
// longer a target. Kept because it is one expression and removes a footgun if a
// host ever needs it.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', 'VITE_')
  return {
    base: env.VITE_BASE_PATH || '/',
    plugins: [react()],
    server: {
      host: '0.0.0.0',
      port: 5173,
      strictPort: true,
    },
  }
})
