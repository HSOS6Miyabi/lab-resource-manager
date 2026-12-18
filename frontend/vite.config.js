import { defineConfig } from "vite";
export default defineConfig({
  base: "./",
  server: { proxy: { "/api": process.env.LAB_API || "http://127.0.0.1:8080" } },
  build: { target: "es2022", sourcemap: false },
  worker: { format: "es" },
});
