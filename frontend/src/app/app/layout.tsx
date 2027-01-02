import type { Metadata } from "next";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "Control Plane",
  description:
    "Kairem Control Plane (app.kairem.com): tenant overview, multi-dialect chat playground, BYOK 2-tier key pool, fail-closed routing DSL, and outbound local GPU nodes.",
};

export default function ControlPlaneLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return <AppShell>{children}</AppShell>;
}
