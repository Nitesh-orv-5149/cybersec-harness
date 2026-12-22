import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const backend = 'http://127.0.0.1:4317';
const dashboardOrigins = new Set(['http://127.0.0.1:5173', 'http://localhost:5173']);

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: backend,
        changeOrigin: true,
        configure(proxy) {
          proxy.on('proxyReq', (outgoing, incoming) => {
            const origin = incoming.headers.origin;
            if (origin && dashboardOrigins.has(origin) && origin === `http://${incoming.headers.host}`) {
              outgoing.setHeader('origin', backend);
            }
          });
        },
      },
      '/ws': { target: 'ws://127.0.0.1:4317', ws: true },
    },
  },
});
