import type { BackendHandshake, ConnectionConfig } from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly details: unknown;

  constructor(status: number, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

interface TauriInternals {
  invoke?: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
    __TAURI__?: { core?: TauriInternals };
  }
}

const STORAGE_KEY = "tracelens.desktop.connection";
let connectionState: ConnectionConfig = { baseUrl: "", token: "", source: "proxy" };

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export function setConnection(cfg: Partial<ConnectionConfig>): ConnectionConfig {
  connectionState = {
    baseUrl: cfg.baseUrl !== undefined ? normalizeBaseUrl(cfg.baseUrl) : connectionState.baseUrl,
    token: cfg.token !== undefined ? cfg.token.trim() : connectionState.token,
    source: cfg.source ?? connectionState.source,
  };
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(connectionState));
    }
  } catch {
    // Ignore storage unavailability in restricted contexts
  }
  return { ...connectionState };
}

export function getConnection(): ConnectionConfig {
  return { ...connectionState };
}

export function clearConnection(): void {
  connectionState = { baseUrl: "", token: "", source: "proxy" };
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Ignore
  }
}

export async function initConnectionFromRuntime(): Promise<ConnectionConfig> {
  const tauriInvoke =
    typeof window !== "undefined"
      ? window.__TAURI_INTERNALS__?.invoke ?? window.__TAURI__?.core?.invoke
      : undefined;
  if (typeof tauriInvoke === "function") {
    try {
      const hs = await tauriInvoke<BackendHandshake>("get_backend_handshake");
      if (hs && hs.host && hs.port && hs.token) {
        return setConnection({ baseUrl: `http://${hs.host}:${hs.port}`, token: hs.token, source: "tauri" });
      }
    } catch {
      // Fall through to saved/env connection
    }
  }
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<ConnectionConfig>;
        if (typeof parsed.baseUrl === "string" || typeof parsed.token === "string") {
          return setConnection({ baseUrl: parsed.baseUrl ?? "", token: parsed.token ?? "", source: parsed.source ?? "manual" });
        }
      }
    }
  } catch {
    // Ignore corrupt local storage
  }
  return getConnection();
}

export async function request<T>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  body?: unknown,
): Promise<T> {
  const { baseUrl, token } = connectionState;
  const headers: Record<string, string> = {};
  if (path.startsWith("/api/v1/") && token) headers["Authorization"] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let res: Response;
  try {
    res = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new ApiError(0, `Network error calling ${method} ${path}: ${detail}`, err);
  }
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }
  if (!res.ok) {
    const errObj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    const msg =
      (errObj && typeof errObj.error === "string" && errObj.error) ||
      (errObj && typeof errObj.message === "string" && errObj.message) ||
      res.statusText ||
      `HTTP ${res.status}`;
    throw new ApiError(res.status, msg, parsed);
  }
  return parsed as T;
}

export function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v) !== "") sp.set(k, String(v));
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}
