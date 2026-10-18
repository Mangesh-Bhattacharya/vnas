import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: { target: "es2022", sourcemap: false },
  server: {
    // `npm run dev:web` talks to a local vnasd; same-origin in production (vnasd serves dist/).
    proxy: { "/api": process.env.VNAS_DEV_SERVER ?? "http://127.0.0.1:8080" },
  },
});
