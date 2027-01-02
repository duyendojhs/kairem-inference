import Link from "next/link";
import { KairemLogoMark } from "./Icons";

export function PublicFooter() {
  return (
    <footer className="border-t border-[var(--color-border)] bg-[var(--color-card)]">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-10 sm:px-6 md:flex-row md:items-center md:justify-between lg:px-8">
        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-[var(--color-foreground)]">
            <KairemLogoMark className="h-5 w-5" />
            <span className="font-mono">Kairem Universal AI Inference Mesh</span>
          </div>
          <p className="text-xs text-[var(--color-muted-foreground)]">
            Deterministic Rust gateway · Zero-Prompt-Retention (I-01) · Build Contract v1.0 · Apache-2.0
          </p>
        </div>

        <nav aria-label="Footer navigation" className="flex flex-wrap items-center gap-5 text-xs text-[var(--color-muted-foreground)]">
          <Link href="/" className="hover:text-[var(--color-foreground)]">
            kairem.com
          </Link>
          <Link href="/docs" className="hover:text-[var(--color-foreground)]">
            Documentation
          </Link>
          <Link href="/app" className="hover:text-[var(--color-foreground)]">
            app.kairem.com Console
          </Link>
          <Link href="/app/chat" className="hover:text-[var(--color-foreground)]">
            Chat Playground
          </Link>
          <Link href="/app/routing" className="hover:text-[var(--color-foreground)]">
            Routing Policy
          </Link>
        </nav>
      </div>
    </footer>
  );
}
