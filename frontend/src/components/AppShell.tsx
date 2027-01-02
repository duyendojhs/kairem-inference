"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import {
  fetchRuntimeGatewayConfig,
  getGatewayBaseUrl,
  isDemoModeEnabled,
  probeGatewayHealth,
  type GatewayHealthMode,
  type GatewayHealthStatus,
} from "@/lib/gateway";
import {
  CloseIcon,
  KairemLogoMark,
  KeyIcon,
  LayoutGridIcon,
  MenuIcon,
  RouteIcon,
  ServerNodeIcon,
  ShieldCheckIcon,
  TerminalIcon,
} from "./Icons";

interface NavItem {
  href: string;
  label: string;
  description: string;
  icon: "overview" | "chat" | "keys" | "routing" | "nodes";
}

const NAV_ITEMS: readonly NavItem[] = [
  { href: "/app", label: "Overview", description: "Spend & mesh health", icon: "overview" },
  { href: "/app/chat", label: "Chat Playground", description: "Multi-dialect streaming", icon: "chat" },
  { href: "/app/keys", label: "BYOK & Key Pool", description: "2-tier vault & 85% rotation", icon: "keys" },
  { href: "/app/routing", label: "Routing & Budget", description: "Fail-closed DSL & parity", icon: "routing" },
  { href: "/app/nodes", label: "Local GPU Nodes", description: "Outbound mTLS mesh", icon: "nodes" },
];

function NavIcon({ kind }: { kind: NavItem["icon"] }) {
  switch (kind) {
    case "overview":
      return <LayoutGridIcon className="h-4 w-4 shrink-0" />;
    case "chat":
      return <TerminalIcon className="h-4 w-4 shrink-0" />;
    case "keys":
      return <KeyIcon className="h-4 w-4 shrink-0" />;
    case "routing":
      return <RouteIcon className="h-4 w-4 shrink-0" />;
    case "nodes":
      return <ServerNodeIcon className="h-4 w-4 shrink-0" />;
  }
}

function getGatewayBadgeMeta(
  mode: GatewayHealthMode,
  isChecking: boolean
): { label: string; shortLabel: string; dotClass: string; textClass: string } {
  if (isChecking) {
    return {
      label: "Gateway: Checking...",
      shortLabel: "Checking...",
      dotClass: "bg-slate-400",
      textClass: "text-[var(--color-muted-foreground)]",
    };
  }
  switch (mode) {
    case "live":
      return {
        label: "Gateway: Live",
        shortLabel: "Live",
        dotClass: "bg-[var(--color-accent)]",
        textClass: "text-[var(--color-accent)]",
      };
    case "degraded":
      return {
        label: "Gateway: Degraded (503)",
        shortLabel: "Degraded (503)",
        dotClass: "bg-amber-400",
        textClass: "text-amber-300",
      };
    case "unreachable":
      return {
        label: "Gateway: Unreachable",
        shortLabel: "Unreachable",
        dotClass: "bg-[var(--color-destructive)]",
        textClass: "text-red-300",
      };
    case "demo":
      return {
        label: "Mode: Explicit Demo",
        shortLabel: "Explicit Demo",
        dotClass: "bg-slate-400",
        textClass: "text-slate-300",
      };
  }
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [isChecking, setIsChecking] = useState(true);
  const [health, setHealth] = useState<GatewayHealthStatus>(() => ({
    mode: isDemoModeEnabled() ? "demo" : "unreachable",
    baseUrl: getGatewayBaseUrl(),
    zprEnforced: true,
    checkedAtIso: "",
  }));

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const config = await fetchRuntimeGatewayConfig(controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      const status = await probeGatewayHealth({
        baseUrl: config.apiBaseUrl,
        demoMode: config.demoMode,
        signal: controller.signal,
      });
      if (!controller.signal.aborted) {
        setHealth(status);
        setIsChecking(false);
      }
    })();
    return () => controller.abort();
  }, []);

  const badge = getGatewayBadgeMeta(health.mode, isChecking);

  function isActive(href: string): boolean {
    if (href === "/app") {
      return pathname === "/app";
    }
    return pathname === href || pathname.startsWith(`${href}/`);
  }

  return (
    <div className="flex min-h-screen flex-col bg-[var(--color-background)] lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-[var(--color-border)] bg-[var(--color-card)] lg:flex">
        <div className="flex h-16 items-center justify-between border-b border-[var(--color-border)] px-5">
          <Link href="/" className="flex items-center gap-2.5 text-sm font-semibold text-[var(--color-foreground)]">
            <KairemLogoMark className="h-6 w-6" />
            <span className="font-mono">app.kairem.com</span>
          </Link>
        </div>

        <nav aria-label="Control plane navigation" className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`flex items-start gap-3 rounded-md px-3 py-2.5 text-sm transition-colors ${
                  active
                    ? "border border-[var(--color-accent)]/40 bg-[var(--color-secondary)] text-[var(--color-foreground)]"
                    : "border border-transparent text-[var(--color-muted-foreground)] hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)]"
                }`}
              >
                <span className={active ? "mt-0.5 text-[var(--color-accent)]" : "mt-0.5"}>
                  <NavIcon kind={item.icon} />
                </span>
                <span className="flex flex-col">
                  <span className="font-medium leading-5">{item.label}</span>
                  <span className="text-[11px] text-[var(--color-muted-foreground)]">
                    {item.description}
                  </span>
                </span>
              </Link>
            );
          })}
        </nav>

        <div className="space-y-2 border-t border-[var(--color-border)] p-4">
          <div className="flex items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-primary)] px-2.5 py-2 font-mono text-[11px] text-[var(--color-accent)]">
            <ShieldCheckIcon className="h-3.5 w-3.5 shrink-0" />
            <span>Zero-Prompt-Retention: Active</span>
          </div>
          <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-2.5 py-2 font-mono text-[11px] text-[var(--color-muted-foreground)]">
            <div className="flex items-center justify-between gap-2">
              <span>Gateway</span>
              <span className={badge.textClass}>{badge.shortLabel}</span>
            </div>
            <div className="mt-1 truncate text-[10px]">{health.baseUrl}</div>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-[var(--color-border)] bg-[var(--color-background)]/95 px-4 backdrop-blur sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle control plane menu"
              aria-expanded={mobileOpen}
              aria-controls="mobile-console-nav"
              onClick={() => setMobileOpen((prev) => !prev)}
              className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-foreground)] lg:hidden"
            >
              {mobileOpen ? <CloseIcon className="h-4 w-4" /> : <MenuIcon className="h-4 w-4" />}
            </button>
            <Link
              href="/"
              className="flex items-center gap-2 font-mono text-xs font-semibold text-[var(--color-foreground)] lg:hidden"
            >
              <KairemLogoMark className="h-5 w-5" />
              <span>app.kairem.com</span>
            </Link>
            <div className="hidden items-center gap-2 font-mono text-xs text-[var(--color-muted-foreground)] lg:flex">
              <span>Tenant:</span>
              <span className="rounded border border-[var(--color-border)] bg-[var(--color-card)] px-2 py-0.5 text-[var(--color-foreground)]">
                ten_kairem_prod
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--color-accent)]/40 bg-[var(--color-card)] px-2.5 py-1 font-mono text-[11px] text-[var(--color-accent)]">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]" aria-hidden="true" />
              <span className="hidden sm:inline">Zero-Prompt-Retention: Active</span>
              <span className="sm:hidden">ZPR: Strict</span>
            </span>

            <span
              data-testid="gateway-status-badge"
              className={`inline-flex items-center gap-1.5 rounded-full border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1 font-mono text-[11px] ${badge.textClass}`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${badge.dotClass}`} aria-hidden="true" />
              <span>{badge.label}</span>
            </span>

            <Link
              href="/docs"
              className="hidden rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1.5 text-xs font-medium text-[var(--color-foreground)] hover:border-[var(--color-accent)] sm:inline-flex"
            >
              Docs
            </Link>
          </div>
        </header>

        {/* Mobile Drawer (mounted with hidden so aria-controls always resolves) */}
        <nav
          id="mobile-console-nav"
          aria-label="Mobile control plane navigation"
          hidden={!mobileOpen}
          className="border-b border-[var(--color-border)] bg-[var(--color-card)] p-3 lg:hidden"
        >
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
            {NAV_ITEMS.map((item) => {
              const active = isActive(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  onClick={() => setMobileOpen(false)}
                  className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm ${
                    active
                      ? "bg-[var(--color-secondary)] font-medium text-[var(--color-foreground)]"
                      : "text-[var(--color-muted-foreground)] hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)]"
                  }`}
                >
                  <NavIcon kind={item.icon} />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
        </nav>

        <main id="main-content" className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
