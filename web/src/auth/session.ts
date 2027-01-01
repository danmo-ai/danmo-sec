import type { AuthConfig } from "../api/client";

const KEY = "danmo-sec.session.v1";

export function loadSession(): AuthConfig | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (!raw) return null;
    const value = JSON.parse(raw) as Partial<AuthConfig>;
    if (typeof value.serverUrl !== "string" || typeof value.accessToken !== "string") return null;
    return {
      serverUrl: value.serverUrl,
      accessToken: value.accessToken,
      organizationId: value.organizationId ?? "",
      subject: value.subject ?? "",
      roles: value.roles ?? "",
    };
  } catch { return null; }
}
export function saveSession(config: AuthConfig): void { sessionStorage.setItem(KEY, JSON.stringify(config)); }
export function clearSession(): void { sessionStorage.removeItem(KEY); }
