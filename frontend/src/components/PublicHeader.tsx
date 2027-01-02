import Link from "next/link";
import { ArrowRightIcon, KairemLogoMark } from "./Icons";

export function PublicHeader() {
  return (
    <header className="sticky top-0 z-40 border-b border-[var(--color-border)] bg-[var(--color-background)]/95 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <Link
          href="/"
          className="flex items-center gap-2.5 text-sm font-semibold tracking-tight text-[var(--color-foreground)]"
        >
          <KairemLogoMark className="h-6 w-6 text-[var(--color-foreground)]" />
          <span className="font-mono text-sm tracking-tight">kairem.com</span>
        </Link>

        <nav aria-label="Primary navigation" className="hidden items-center gap-6 md:flex">
          <Link
            href="/docs"
            className="text-sm text-[var(--color-muted-foreground)] transition-colors hover:text-[var(--color-foreground)]"
          >
            Docs
          </Link>
          <Link
            href="/#benchmarks"
            className="text-sm text-[var(--color-muted-foreground)] transition-colors hover:text-[var(--color-foreground)]"
          >
            Benchmarks
          </Link>
          <Link
            href="/#invariants"
            className="text-sm text-[var(--color-muted-foreground)] transition-colors hover:text-[var(--color-foreground)]"
          >
            Invariants
          </Link>
          <Link
            href="/#architecture"
            className="text-sm text-[var(--color-muted-foreground)] transition-colors hover:text-[var(--color-foreground)]"
          >
            Architecture
          </Link>
        </nav>

        <div className="flex items-center gap-3">
          <Link
            href="/docs"
            className="text-sm text-[var(--color-muted-foreground)] transition-colors hover:text-[var(--color-foreground)] md:hidden"
          >
            Docs
          </Link>
          <Link
            href="/app"
            className="inline-flex items-center gap-1.5 rounded-md bg-[var(--color-accent)] px-3.5 py-2 text-sm font-semibold text-[var(--color-on-accent)] transition-opacity hover:opacity-90"
          >
            <span>Open Console</span>
            <ArrowRightIcon className="h-4 w-4" />
          </Link>
        </div>
      </div>
    </header>
  );
}
