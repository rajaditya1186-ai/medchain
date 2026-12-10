import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const rootDir = path.dirname(fileURLToPath(import.meta.url))
const devPort = Number(process.env.VITE_DEV_PORT) || 5173
const rawApiUrl = process.env.VITE_API_BASE_URL || 'http://localhost:8000'
let apiOrigin = 'http://localhost:8000'
try {
  apiOrigin = new URL(rawApiUrl).origin
} catch {
  apiOrigin = 'http://localhost:8000'
}
const loopbackApiOrigin = apiOrigin.includes('localhost')
  ? apiOrigin.replace('localhost', '127.0.0.1')
  : apiOrigin.replace('127.0.0.1', 'localhost')
const connectSources = Array.from(
  new Set([
    "'self'",
    `ws://localhost:${devPort}`,
    `ws://127.0.0.1:${devPort}`,
    apiOrigin,
    loopbackApiOrigin
  ])
).join(' ')

function scrubZkpBuildAssets() {
  return {
    name: 'scrub-zkp-build-assets',
    apply: 'build',
    closeBundle() {
      const distZkpDir = path.resolve(rootDir, 'dist', 'zkp')
      const etaPrivPath = path.join(distZkpDir, 'eta_private_key.pem')
      if (fs.existsSync(etaPrivPath)) {
        fs.unlinkSync(etaPrivPath)
      }
      const merklePath = path.join(distZkpDir, 'merkle_tree.json')
      if (fs.existsSync(merklePath)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(merklePath, 'utf8'))
          const sanitized = {
            merkle_root: parsed.merkle_root || null,
            depth: parsed.depth || null,
            leaf_count: Array.isArray(parsed.leaves) ? parsed.leaves.length : 0
          }
          fs.writeFileSync(merklePath, JSON.stringify(sanitized, null, 2), 'utf8')
        } catch {
          fs.unlinkSync(merklePath)
        }
      }
    }
  }
}

export default defineConfig({
  plugins: [
    react(),
    scrubZkpBuildAssets(),
    {
      name: 'dev-security-headers',
      configureServer(server) {
        server.middlewares.use((_req, res, next) => {
          res.setHeader('X-Content-Type-Options', 'nosniff')
          res.setHeader('X-Frame-Options', 'DENY')
          res.setHeader(
            'Content-Security-Policy',
            `default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src ${connectSources}; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';`
          )
          next()
        })
      }
    }
  ],
  server: {
    port: devPort
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          react_vendor: ['react', 'react-dom']
        }
      }
    },
    chunkSizeWarningLimit: 600
  }
})
