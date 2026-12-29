import { describe, expect, it, vi } from "vitest";
import { ApiError, clearConnection, request, setConnection } from "../api/http";

describe("HTTP transport hardening", () => {
  it("wraps fetch network failures in ApiError(0, ...)", async () => {
    clearConnection();
    setConnection({ baseUrl: "http://127.0.0.1:59999", token: "tok-1", source: "manual" });
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    try {
      await expect(request("GET", "/api/v1/overview")).rejects.toMatchObject({
        name: "ApiError",
        status: 0,
      });
      await request("GET", "/api/v1/overview").catch((err) => {
        expect(err).toBeInstanceOf(ApiError);
        expect(err.message).toContain("Network error");
      });
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles non-JSON 502 responses cleanly without crashing JSON.parse", async () => {
    clearConnection();
    setConnection({ baseUrl: "http://127.0.0.1:59999", token: "tok-1", source: "manual" });
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response("<html>Bad Gateway</html>", { status: 502, statusText: "Bad Gateway" }),
    );
    try {
      await expect(request("GET", "/api/v1/projects")).rejects.toMatchObject({
        name: "ApiError",
        status: 502,
      });
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
