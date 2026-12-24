import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import App from "./App";
import { I18nProvider, preloadInitialLocale } from "./i18n";
import { applyTheme, getStoredTheme } from "./theme";

applyTheme(getStoredTheme());

const root = createRoot(document.getElementById("root")!);
void preloadInitialLocale().finally(() => {
  root.render(
    <StrictMode>
      <I18nProvider>
        <App />
      </I18nProvider>
    </StrictMode>
  );
});
