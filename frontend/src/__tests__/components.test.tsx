import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GET as getHealth } from "@/app/api/health/route";
import DocsPage from "@/app/docs/page";
import LandingPage from "@/app/page";
import { AppShell } from "@/components/AppShell";
import { ByokVaultManager } from "@/components/ByokVaultManager";
import { ChatPlayground } from "@/components/ChatPlayground";
import {
  LocalNodesConsole,
  shellSingleQuote,
  validateLoopbackEngineUrl,
} from "@/components/LocalNodesConsole";
import { ProtocolQuickstart } from "@/components/ProtocolQuickstart";
import { RoutingPolicyEditor } from "@/components/RoutingPolicyEditor";
import { getDialectEndpoint } from "@/lib/gateway";

vi.mock("next/navigation", () => ({
  usePathname: () => "/app/chat",
}));

afterEach(() => {
  vi.restoreAllMocks();
  cleanup();
});

describe("Kairem Frontend Components & Accessibility", () => {
  it("switches protocol dialects via click and ArrowRight keyboard navigation in ProtocolQuickstart", () => {
    render(<ProtocolQuickstart />);

    const openAiTab = screen.getByRole("tab", { name: "OpenAI" });
    expect(openAiTab).toHaveAttribute("aria-controls", "quickstart-tabpanel");
    expect(
      screen.getByText("POST https://api.kairem.com/v1/chat/completions")
    ).toBeInTheDocument();

    // Keyboard ArrowRight moves selection to Anthropic
    fireEvent.keyDown(openAiTab, { key: "ArrowRight" });
    expect(screen.getByText("POST https://api.kairem.com/v1/messages")).toBeInTheDocument();
    expect(screen.getByRole("tabpanel")).toHaveAttribute(
      "aria-labelledby",
      "quickstart-tab-anthropic"
    );

    fireEvent.click(screen.getByRole("tab", { name: "Ollama" }));
    expect(screen.getByText("POST https://api.kairem.com/api/chat")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "SDK" }));
    expect(screen.getByText(/kairem-node/)).toBeInTheDocument();
  });

  it("blocks saving paid routing policies without a positive hard budget cap (I-17) and shows local-session preview notice", () => {
    render(<RoutingPolicyEditor />);

    expect(screen.getByRole("note", { name: /Local session preview notice/i })).toHaveTextContent(
      /not persisted to Postgres/i
    );

    const saveBtn = screen.getByRole("button", { name: /Save Routing Policy/i });
    expect(saveBtn).toBeEnabled();

    fireEvent.click(screen.getByLabelText(/free-then-paid/i));
    expect(screen.getByRole("alert")).toHaveTextContent(/Fail-closed \(I-17\)/);
    expect(saveBtn).toBeDisabled();

    const capInput = screen.getByLabelText(/Hard Budget Cap \(USD\)/i);
    fireEvent.change(capInput, { target: { value: "25" } });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(saveBtn).toBeEnabled();
  });

  it("redacts BYOK secrets immediately from uncontrolled input, shows preview notice, and clears stale notices on error (I-02)", () => {
    render(<ByokVaultManager />);

    expect(screen.getByRole("note", { name: /Local session preview notice/i })).toHaveTextContent(
      /not persisted to Postgres/i
    );

    const rawSecret = ["sk", "live", "fixture", "000000005544"].join("-");
    const labelInput = screen.getByLabelText(/Key Label/i);
    const secretInput = screen.getByLabelText(/API Key Secret/i) as HTMLInputElement;

    fireEvent.change(labelInput, { target: { value: "Test Production Key" } });
    fireEvent.change(secretInput, { target: { value: rawSecret } });
    fireEvent.click(screen.getByRole("button", { name: /Store Encrypted Key/i }));

    expect(secretInput.value).toBe("");
    expect(screen.getByText("Test Production Key")).toBeInTheDocument();
    expect(screen.getByText("••••••••5544")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(rawSecret);

    // Submitting invalid empty form clears previous success status notice
    fireEvent.click(screen.getByRole("button", { name: /Store Encrypted Key/i }));
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("defaults Chat Playground to Live Gateway mode and shows an honest redacted error alert when gateway is unreachable (never faking streaming)", async () => {
    const leakedSecret = ["km", "live", "fixture", "00000000"].join("_");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "/api/config") {
        return new Response(
          JSON.stringify({ apiBaseUrl: "https://api.kairem.com", demoMode: false }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new TypeError(`connect ECONNREFUSED using Bearer ${leakedSecret}`);
    });

    render(<ChatPlayground />);

    const spendSelect = screen.getByLabelText(/Spend Mode/i) as HTMLSelectElement;
    expect(spendSelect.value).toBe("strict-free");
    expect(screen.getByText(/X-Kairem-ZPR: strict/i)).toBeInTheDocument();
    expect(screen.getByTestId("connection-mode-badge")).toHaveTextContent("Live Gateway");

    const apiKeyInput = screen.getByLabelText(/Gateway API Key/i) as HTMLInputElement;
    fireEvent.change(apiKeyInput, { target: { value: leakedSecret } });

    fireEvent.click(screen.getByRole("button", { name: /Send Stream/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/ECONNREFUSED/i);
    });

    expect(screen.getByRole("alert").textContent).toContain("[REDACTED]");
    expect(document.body.textContent).not.toContain(leakedSecret);
    expect(screen.queryByTestId("tool-call-badge")).not.toBeInTheDocument();
    expect(screen.queryByText(/\[OpenAI SSE\]/i)).not.toBeInTheDocument();
  });

  it("supports explicit Offline Demo toggle, immediate Abort Stream (I-08), and Anthropic toolu_mesh_01 merge (I-06)", async () => {
    expect(getDialectEndpoint("gemini", "gemini-2.5-pro")).toBe(
      "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );

    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ apiBaseUrl: "https://api.kairem.com", demoMode: false }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    render(<ChatPlayground />);

    // Explicitly switch from Live Gateway to Offline Demo
    fireEvent.click(screen.getByRole("button", { name: /Offline Demo/i }));
    expect(screen.getByTestId("connection-mode-badge")).toHaveTextContent(
      "Offline Demo (Explicit)"
    );

    // Verify immediate Abort Stream (I-08)
    const sendBtn = screen.getByRole("button", { name: /Send Stream/i });
    const abortBtn = screen.getByRole("button", { name: /Abort Stream/i });
    expect(abortBtn).toBeDisabled();

    fireEvent.click(sendBtn);
    expect(abortBtn).toBeEnabled();

    fireEvent.click(abortBtn);
    await waitFor(() => {
      expect(screen.getByText(/STREAM ABORTED \(I-08\)/i)).toBeInTheDocument();
    });

    // Switch to Anthropic and verify full demo stream completes with one merged toolu_mesh_01 badge
    fireEvent.change(screen.getByLabelText(/Ingress Dialect/i), {
      target: { value: "anthropic" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Send Stream/i }));

    await waitFor(
      () => {
        expect(screen.getByRole("status")).toHaveTextContent(/Completed \(offline-demo\)/i);
      },
      { timeout: 3000 }
    );

    const badges = screen.getAllByTestId("tool-call-badge");
    expect(badges).toHaveLength(1);
    expect(badges[0]).toHaveTextContent("tool_call: route_select");
    expect(badges[0]).toHaveTextContent("id=toolu_mesh_01");
    expect(badges[0]).toHaveTextContent('"tier":"tier1-free"');
  });

  it("renders honest gateway health badges in AppShell from runtime /api/config + /readyz probe", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "/api/config") {
        return new Response(
          JSON.stringify({ apiBaseUrl: "https://gw.kairem.test", demoMode: false }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "https://gw.kairem.test/readyz") {
        return new Response(JSON.stringify({ status: "degraded" }), { status: 503 });
      }
      return new Response("not found", { status: 404 });
    });

    render(
      <AppShell>
        <div>Console body</div>
      </AppShell>
    );

    await waitFor(() => {
      expect(screen.getByTestId("gateway-status-badge")).toHaveTextContent(
        "Gateway: Degraded (503)"
      );
    });
    expect(screen.getByText("https://gw.kairem.test")).toBeInTheDocument();
  });

  it("enforces loopback-only URL validation, POSIX shell escaping, token masking, and node revocation (I-02, I-04, I-11)", () => {
    expect(validateLoopbackEngineUrl("http://127.0.0.1:11434").valid).toBe(true);
    expect(validateLoopbackEngineUrl("http://localhost:8000").valid).toBe(true);
    expect(validateLoopbackEngineUrl("http://[::1]:11434").valid).toBe(true);
    expect(validateLoopbackEngineUrl("http://169.254.169.254/latest").valid).toBe(false);
    expect(validateLoopbackEngineUrl("https://127.0.0.1:11434").valid).toBe(false);
    expect(shellSingleQuote("node'$(id)")).toBe("'node'\\''$(id)'");

    render(<LocalNodesConsole />);

    expect(screen.getByRole("note", { name: /Local session preview notice/i })).toHaveTextContent(
      /not persisted to Postgres/i
    );

    // Enter non-loopback metadata IP -> must reject and refuse to emit enrollment command
    const engineInput = screen.getByLabelText(/Loopback Engine URL/i);
    fireEvent.change(engineInput, { target: { value: "http://169.254.169.254/latest" } });
    expect(screen.getByRole("alert")).toHaveTextContent(/Non-loopback host/i);
    expect(screen.queryByText(/Redacted Enrollment Command/i)).not.toBeInTheDocument();

    // Restore valid loopback URL and test shell escaping + token rotation + revocation
    fireEvent.change(engineInput, { target: { value: "http://127.0.0.1:11434" } });
    fireEvent.change(screen.getByLabelText(/Node Identifier/i), {
      target: { value: "gpu'node$(id)" },
    });
    expect(screen.getByText(/--node-id 'gpu'\\''node\$\(id\)'/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Rotate Enrollment Token/i }));
    expect(document.body.textContent).not.toMatch(/ntok_ephemeral_/);

    const revokeButtons = screen.getAllByRole("button", { name: /^Revoke$/i });
    expect(revokeButtons.length).toBeGreaterThan(0);
    fireEvent.click(revokeButtons[0]!);
    expect(screen.getByRole("status")).toHaveTextContent(/Sent Revoke frame/i);
  });

  it("renders accessible landmarks, verified B5 benchmarks, and all 19 invariants on public pages", () => {
    const { container } = render(<LandingPage />);

    expect(container.querySelector("header")).not.toBeNull();
    expect(container.querySelector("nav")).not.toBeNull();
    expect(container.querySelector("main#main-content")).not.toBeNull();
    expect(container.querySelector("footer")).not.toBeNull();

    expect(screen.getByText(/11\.13x–18\.85x RPS/i)).toBeInTheDocument();
    expect(screen.getByText(/11\.73x–30\.77x lower p99/i)).toBeInTheDocument();
    expect(screen.getByText(/13\.02x lower RSS/i)).toBeInTheDocument();
    expect(screen.getByText(/100% exact \(120\/120\)/i)).toBeInTheDocument();
    expect(screen.getByText("I-01")).toBeInTheDocument();
    expect(screen.getByText("I-19")).toBeInTheDocument();

    render(<DocsPage />);
    expect(screen.getByText(/Multi-Protocol Endpoint Reference/i)).toBeInTheDocument();
  });

  it("returns 200 OK JSON from GET /api/health", async () => {
    const response = await getHealth();
    expect(response.status).toBe(200);
    const body = (await response.json()) as { status: string; service: string };
    expect(body).toEqual({ status: "ok", service: "kairem-web" });
  });
});
