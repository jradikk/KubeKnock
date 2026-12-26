import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The Go server embeds the result.
export default defineConfig({
  plugins: [react()],
  // Everything is a file of its own, because the content security policy allows
  // nothing inline.
  build: { outDir: '../internal/ui/dist', emptyOutDir: true, assetsInlineLimit: 0 },
})
