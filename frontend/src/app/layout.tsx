import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "@/components/providers";
import { AppShell } from "@/components/app-shell";

export const metadata: Metadata = {
  title: "Mini-Forge · Denial triage operations",
  description: "PHI-safe denial triage agent: operations console",
  robots: { index: false, follow: false },
};

// Dark is the default; a stored light preference is applied before paint to avoid a flash.
const themeScript = `try{if(localStorage.getItem("miniforge-theme")==="light"){document.documentElement.classList.remove("dark")}}catch(e){}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
