import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // the browser calls /api/..., Vite forwards it to FastAPI
      "/api": {
        target: "http://127.0.0.1:8000", // change to 8001 if that's the port you run uvicorn on
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ""),
      },
    },
  },
});