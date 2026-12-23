import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: { port: 5199, strictPort: true, host: "127.0.0.1" },
  build: {
    target: "es2022",
    // The content policy refuses `data:` URLs: everything stays a file of the application.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  test: { environment: "happy-dom", restoreMocks: true },
});
