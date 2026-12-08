"use client";

import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

type Theme = "dark" | "light";
const ThemeContext = React.createContext<{ theme: Theme; toggle: () => void }>({ theme: "dark", toggle: () => {} });
export const useTheme = () => React.useContext(ThemeContext);

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = React.useState(
    () =>
      new QueryClient({
        defaultOptions: {
          // Keep the previous render while refetching (no layout jump), retry once, refresh on focus.
          queries: { retry: 1, staleTime: 5_000, refetchOnWindowFocus: true, placeholderData: (prev: unknown) => prev },
        },
      }),
  );
  const [theme, setTheme] = React.useState<Theme>("dark");

  React.useEffect(() => {
    setTheme(document.documentElement.classList.contains("dark") ? "dark" : "light");
  }, []);

  const toggle = React.useCallback(() => {
    setTheme((current) => {
      const next: Theme = current === "dark" ? "light" : "dark";
      document.documentElement.classList.toggle("dark", next === "dark");
      try {
        localStorage.setItem("miniforge-theme", next); // UI preference only
      } catch {
        /* storage unavailable: preference lasts for this session */
      }
      return next;
    });
  }, []);

  return (
    <QueryClientProvider client={client}>
      <ThemeContext.Provider value={{ theme, toggle }}>{children}</ThemeContext.Provider>
    </QueryClientProvider>
  );
}
