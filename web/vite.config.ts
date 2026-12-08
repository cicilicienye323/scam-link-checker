import { fileURLToPath } from "node:url"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  server: {
    // The Go server owns every non-UI route during development.
    proxy: { "/healthz": "http://127.0.0.1:8090", "/api": "http://127.0.0.1:8090" },
  },
  build: { outDir: "dist", emptyOutDir: false },
})
