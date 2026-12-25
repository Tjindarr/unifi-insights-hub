// Server-backed auth. The Fastify backend issues an httpOnly session
// cookie on /api/login. We mirror minimal state to localStorage so the
// router guards can decide quickly, and verify against /api/me on load
// plus redirect to /login whenever any API call returns 401.

const SESSION_KEY = "unifi-dash-session";
const MUST_CHANGE_KEY = "unifi-dash-must-change";

const DEFAULT_PASSWORD = "admin";

let redirectingToLogin = false;
let authDisabledFlag = false;

export function isAuthDisabled(): boolean {
  return authDisabledFlag;
}

export class UnauthorizedError extends Error {
  constructor() {
    super("unauthorized");
    this.name = "UnauthorizedError";
  }
}

export function clearSession(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(MUST_CHANGE_KEY);
}

export function handleUnauthorized(): void {
  authDisabledFlag = false;
  clearSession();
  if (typeof window === "undefined") return;
  if (redirectingToLogin || window.location.pathname === "/login") return;
  redirectingToLogin = true;
  window.location.replace("/login");
}

export async function apiFetch(
  input: RequestInfo | URL,
  init?: RequestInit,
): Promise<Response> {
  const res = await fetch(input, { credentials: "same-origin", ...init });
  if (res.status === 401) {
    handleUnauthorized();
    throw new UnauthorizedError();
  }
  return res;
}

export function isAuthenticated(): boolean {
  if (authDisabledFlag) return true;
  if (typeof window === "undefined") return false;
  return localStorage.getItem(SESSION_KEY) === "ok";
}

export function mustChangePassword(): boolean {
  if (authDisabledFlag) return false;
  if (typeof window === "undefined") return false;
  return localStorage.getItem(MUST_CHANGE_KEY) === "1";
}

export type SessionCheckResult =
  | { ok: true; mustChange: boolean; authDisabled: boolean }
  | { ok: false };

export async function verifySession(): Promise<SessionCheckResult> {
  try {
    const r = await fetch("/api/me", { credentials: "same-origin" });
    if (r.status === 401) {
      authDisabledFlag = false;
      clearSession();
      return { ok: false };
    }
    if (r.ok) {
      const ct = r.headers.get("content-type") ?? "";
      if (ct.includes("application/json")) {
        const j = (await r.json()) as {
          ok?: boolean;
          mustChange?: boolean;
          authDisabled?: boolean;
        };
        if (j.ok) {
          authDisabledFlag = !!j.authDisabled;
          if (authDisabledFlag) {
            clearSession();
            return { ok: true, mustChange: false, authDisabled: true };
          }
          if (typeof window !== "undefined") {
            localStorage.setItem(SESSION_KEY, "ok");
            if (j.mustChange) localStorage.setItem(MUST_CHANGE_KEY, "1");
            else localStorage.removeItem(MUST_CHANGE_KEY);
          }
          return { ok: true, mustChange: !!j.mustChange, authDisabled: false };
        }
        authDisabledFlag = false;
        clearSession();
        return { ok: false };
      }
    }
  } catch {
    // Backend temporarily unreachable (or frontend-only preview mode):
    // fall back to local state rather than wiping a potentially valid session.
  }
  return isAuthenticated()
    ? { ok: true, mustChange: mustChangePassword(), authDisabled: authDisabledFlag }
    : { ok: false };
}

export type SignInResult =
  | { ok: true; mustChange: boolean }
  | { ok: false; error: string };

export async function signIn(username: string, password: string): Promise<SignInResult> {
  if (!username.trim() || !password.trim()) {
    return { ok: false, error: "Enter a username and password." };
  }
  try {
    const r = await fetch("/api/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (!r.ok) return { ok: false, error: "Invalid username or password." };
    const j = (await r.json()) as { ok: boolean; mustChange?: boolean };
    if (!j.ok) return { ok: false, error: "Invalid username or password." };
    redirectingToLogin = false;
    localStorage.setItem(SESSION_KEY, "ok");
    if (j.mustChange) localStorage.setItem(MUST_CHANGE_KEY, "1");
    else localStorage.removeItem(MUST_CHANGE_KEY);
    return { ok: true, mustChange: !!j.mustChange };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Network error" };
  }
}

export async function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  if (newPassword.length < 8) {
    return { ok: false, error: "New password must be at least 8 characters." };
  }
  if (newPassword === DEFAULT_PASSWORD) {
    return { ok: false, error: "Choose a password other than the default." };
  }
  try {
    const r = await fetch("/api/change-password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    if (r.status === 401) {
      handleUnauthorized();
      return { ok: false, error: "Session expired. Please sign in again." };
    }
    const j = (await r.json()) as { ok: boolean; error?: string };
    if (!j.ok) return { ok: false, error: j.error || "Failed to change password." };
    localStorage.removeItem(MUST_CHANGE_KEY);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Network error" };
  }
}

export async function signOut() {
  clearSession();
  try {
    await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
  } catch { /* ignore */ }
}
