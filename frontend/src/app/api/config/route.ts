import { NextResponse } from "next/server";
import { DEFAULT_API_BASE_URL, normalizeGatewayBaseUrl } from "@/lib/gateway";

export const dynamic = "force-dynamic";

export async function GET() {
  const rawBaseUrl =
    process.env.KAIREM_PUBLIC_API_BASE_URL?.trim() ||
    process.env.NEXT_PUBLIC_API_BASE_URL?.trim() ||
    DEFAULT_API_BASE_URL;

  const apiBaseUrl = normalizeGatewayBaseUrl(rawBaseUrl);
  const demoMode =
    (process.env.KAIREM_DEMO_MODE ?? process.env.NEXT_PUBLIC_KAIREM_DEMO_MODE) === "true";

  return NextResponse.json(
    {
      apiBaseUrl,
      demoMode,
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}
