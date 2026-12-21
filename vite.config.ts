import { defineConfig } from "vite";
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'x3dh-wire-python-kit.zip', prefix: 'x3dh-wire-python-kit' }),
  ],
  base: "/crypto-lab-x3dh-wire/",
  build: { target: "es2022" },
  server: {
    port: 5173,
    host: true
  }
});
