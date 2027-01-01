import { beforeEach, describe, expect, it, vi } from "vitest";
import { clearSession, loadSession, saveSession } from "./session";

describe("session", () => {
  beforeEach(() => {
    sessionStorage.clear();
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: { getItem: vi.fn() },
    });
  });
  it("round-trips only for the current browser session", () => {
    const config = {
      serverUrl: "http://127.0.0.1:7901", accessToken: "secret", organizationId: "org",
      subject: "subject", roles: "owner",
    };
    saveSession(config);
    expect(loadSession()).toEqual(config);
    expect(vi.mocked(localStorage.getItem)).not.toHaveBeenCalled();
    clearSession();
    expect(loadSession()).toBeNull();
  });
  it("rejects malformed stored data", () => {
    sessionStorage.setItem("danmo-sec.session.v1", "not-json");
    expect(loadSession()).toBeNull();
  });
});
