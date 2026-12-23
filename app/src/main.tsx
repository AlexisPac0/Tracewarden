import "@fontsource-variable/hanken-grotesk/wght.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "./styles.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { tauri } from "./api";

// `npm run dev` in a browser has no Rust side: it shows an invented machine. The application never holds it.
const api = import.meta.env.DEV && !("__TAURI_INTERNALS__" in window) ? (await import("./demo")).demo : tauri;

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <App api={api} />
    </StrictMode>,
  );
}
