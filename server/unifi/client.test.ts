import { beforeEach, describe, expect, it, vi } from "vitest";
import { fetch } from "undici";
import { UnifiClient, UnifiRateLimitError } from "./client.ts";

vi.mock("undici", () => ({
  Agent: class {},
  fetch: vi.fn(),
}));

const fetchMock = vi.mocked(fetch);

function response(options: {
  status?: number;
  body?: unknown;
  cookies?: string[];
  csrf?: string;
  retryAfter?: string;
}) {
  const status = options.status ?? 200;
  const headers = new Headers();
  if (options.csrf) headers.set("x-csrf-token", options.csrf);
  if (options.retryAfter) headers.set("retry-after", options.retryAfter);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 401 ? "Unauthorized" : status === 429 ? "Too Many Requests" : "OK",
    headers: {
      get: (name: string) => headers.get(name),
      getSetCookie: () => options.cookies ?? [],
    },
    json: async () => options.body ?? { meta: { rc: "ok" }, data: [] },
    text: async () => JSON.stringify(options.body ?? ""),
  } as any;
}

const cfg = { host: "controller.local", user: "readonly", password: "secret", site: "default" };
const urls = () => fetchMock.mock.calls.map((call) => String(call[0]));

beforeEach(() => fetchMock.mockReset());

describe("UnifiClient controller compatibility", () => {
  it("falls back to classic login and removes the UniFi OS proxy prefix", async () => {
    fetchMock
      .mockResolvedValueOnce(response({ status: 401 }))
      .mockResolvedValueOnce(response({ cookies: ["unifises=classic-session; Path=/; Secure"] }))
      .mockResolvedValueOnce(response({ body: { data: [{ subsystem: "lan", status: "ok" }] } }));

    const client = new UnifiClient(cfg);
    await expect(client.health()).resolves.toEqual({ data: [{ subsystem: "lan", status: "ok" }] });

    expect(urls()).toEqual([
      "https://controller.local/api/auth/login",
      "https://controller.local/api/login",
      "https://controller.local/api/s/default/stat/health",
    ]);
    const healthRequest = fetchMock.mock.calls[2][1] as any;
    expect(healthRequest.headers.cookie).toBe("unifises=classic-session");
    expect(healthRequest.headers["x-csrf-token"]).toBeUndefined();
  });

  it("keeps UniFi OS login, proxy paths and CSRF handling unchanged", async () => {
    fetchMock
      .mockResolvedValueOnce(response({ cookies: ["TOKEN=os-session; Secure"], csrf: "csrf-token" }))
      .mockResolvedValueOnce(response({ body: { data: [] } }));

    const client = new UnifiClient(cfg);
    await client.health();

    expect(urls()).toEqual([
      "https://controller.local/api/auth/login",
      "https://controller.local/proxy/network/api/s/default/stat/health",
    ]);
    const healthRequest = fetchMock.mock.calls[1][1] as any;
    expect(healthRequest.headers.cookie).toBe("TOKEN=os-session");
    expect(healthRequest.headers["x-csrf-token"]).toBe("csrf-token");
  });

  it("remembers the classic login endpoint when a session expires", async () => {
    fetchMock
      .mockResolvedValueOnce(response({ status: 401 }))
      .mockResolvedValueOnce(response({ cookies: ["unifises=first; Secure"] }))
      .mockResolvedValueOnce(response({ status: 401 }))
      .mockResolvedValueOnce(response({ cookies: ["unifises=second; Secure"] }))
      .mockResolvedValueOnce(response({ body: { data: [] } }));

    const client = new UnifiClient(cfg);
    await client.health();

    expect(urls()).toEqual([
      "https://controller.local/api/auth/login",
      "https://controller.local/api/login",
      "https://controller.local/api/s/default/stat/health",
      "https://controller.local/api/login",
      "https://controller.local/api/s/default/stat/health",
    ]);
    const retryRequest = fetchMock.mock.calls[4][1] as any;
    expect(retryRequest.headers.cookie).toBe("unifises=second");
  });

  it("does not try another login endpoint after a rate-limit response", async () => {
    fetchMock.mockResolvedValueOnce(response({ status: 429, retryAfter: "120" }));

    const client = new UnifiClient(cfg);
    const error = await client.health().catch((err) => err);

    expect(error).toBeInstanceOf(UnifiRateLimitError);
    expect(error.retryAfterMs).toBe(120_000);
    expect(urls()).toEqual(["https://controller.local/api/auth/login"]);
  });
});
