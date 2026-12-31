import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  base: '/',
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022'
  },
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts']
  }
} as Record<string, unknown>);
