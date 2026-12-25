// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from "next";
import { ThemeInit } from "@/components/theme-init";
import { appPath } from "@/lib/front-door";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "OpsyBots",
  description: "DevSecOps posture across your AWS account",
  icons: {
    icon: [
      { url: appPath("/brand/favicon-32.png"), sizes: "32x32", type: "image/png" },
      { url: appPath("/brand/favicon-192.png"), sizes: "192x192", type: "image/png" },
    ],
    apple: [{ url: appPath("/brand/favicon-180.png"), sizes: "180x180" }],
    shortcut: [appPath("/brand/favicon.ico")],
  },
};

// The root layout is intentionally minimal: just <html>/<body> + global theme
// init. The authenticated app chrome (header, toggles, footer) lives in the
// (app) route group's layout, so standalone pages (the login page, /no-access) render
// clean and centered without the app header.
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="min-h-screen bg-canvas">
        <ThemeInit />
        {children}
      </body>
    </html>
  );
}
