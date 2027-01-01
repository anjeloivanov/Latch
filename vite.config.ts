import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ command }) => ({
  base: './',
  plugins: [
    react(),
    {
      name: 'latch-dev-csp',
      transformIndexHtml(html) {
        if (command !== 'serve') return html
        return html.replace(
          "connect-src 'self';",
          "connect-src 'self' ws://127.0.0.1:5173;",
        )
      },
    },
  ],
}))
