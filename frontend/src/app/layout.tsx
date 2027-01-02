import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "Kairem — Universal AI Inference Mesh",
    template: "%s | Kairem Inference",
  },
  description:
    "Deterministic Rust multi-protocol AI inference router (OpenAI, Anthropic, Gemini, Ollama) with Zero-Prompt-Retention, 2-tier key pools, hard budget caps, and outbound-only local GPU nodes.",
  icons: {
    icon: "/favicon.svg",
  },
};

export const viewport: Viewport = {
  themeColor: "#020617",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[var(--color-background)] text-[var(--color-foreground)] antialiased selection:bg-[var(--color-accent)] selection:text-[var(--color-on-accent)]">
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>
        {children}
      </body>
    </html>
  );
}
