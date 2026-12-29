import { describe, expect, it, vi } from "vitest";
import { ApiError, api, errorMessage } from "./api";

function jsonResponse(payload: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(payload),
  } as unknown as Response;
}

describe("api client", () => {
  it("parses JSON responses from the local backend", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ status: "ok" }));
    vi.stubGlobal("fetch", fetchMock);
    const res = await api.get<{ status: string }>("/system/info");
    expect(res.status).toBe("ok");
    expect(fetchMock).toHaveBeenCalledWith("/api/system/info", expect.objectContaining({ method: "GET" }));
  });

  it("surfaces FastAPI detail messages as ApiError", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: "Target is outside approved scope." }, 422)));
    await expect(api.post("/analyzer/plan", { target_url: "https://example.com" })).rejects.toMatchObject({
      status: 422,
      message: "Target is outside approved scope.",
    });
  });

  it("joins validation error lists", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: [{ msg: "field required" }, { msg: "too long" }] }, 422)));
    const err = await api.post("/projects", {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe("field required; too long");
  });

  it("reports an unreachable backend clearly", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(api.get("/projects")).rejects.toThrow("Cannot reach the local backend");
  });

  it("serialises JSON request bodies", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ id: 1 }, 201));
    vi.stubGlobal("fetch", fetchMock);
    await api.post("/projects", { name: "Demo" });
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.method).toBe("POST");
    expect(init.body).toBe(JSON.stringify({ name: "Demo" }));
    expect((init.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
  });

  it("formats unknown errors", () => {
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
  });
});
