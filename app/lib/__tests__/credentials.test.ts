import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearAwsConnection,
  clearCredentials,
  getDevSessionKeys,
  loadAwsConnection,
  saveAwsConnection,
  setDevSessionKeys,
} from "../credentials";

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

describe("credentials store", () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    const sessionStorage = createMemoryStorage();
    const localStorage = createMemoryStorage();
    Object.defineProperty(globalThis, "window", {
      value: { sessionStorage, localStorage },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    clearCredentials();
    vi.unstubAllEnvs();
    Object.defineProperty(globalThis, "window", {
      value: originalWindow,
      configurable: true,
      writable: true,
    });
  });

  it("saves, loads, and clears a single user's AWS connection metadata", () => {
    const roleA = "arn:aws:iam::111111111111:role/TuffAuditRoleA";
    const roleB = "arn:aws:iam::222222222222:role/TuffAuditRoleB";

    saveAwsConnection("user-a", {
      roleArn: `  ${roleA}  `,
      region: "us-west-2",
      accountAlias: " prod-a ",
    });
    saveAwsConnection("user-b", {
      roleArn: roleB,
      region: "eu-west-1",
      accountAlias: "prod-b",
    });

    expect(loadAwsConnection("user-a")).toEqual({
      roleArn: roleA,
      region: "us-west-2",
      accountAlias: "prod-a",
    });

    clearAwsConnection("user-a");

    expect(loadAwsConnection("user-a")).toBeNull();
    expect(loadAwsConnection("user-b")).toEqual({
      roleArn: roleB,
      region: "eu-west-1",
      accountAlias: "prod-b",
    });
  });

  it("preserves in-memory dev keys when clearAwsConnection removes stale sessionStorage", () => {
    vi.stubEnv("NODE_ENV", "development");
    setDevSessionKeys({
      accessKey: "AKIAIOSFODNN7EXAMPLE",
      secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
    });
    saveAwsConnection("user-dev", {
      roleArn: "arn:aws:iam::123456789012:role/StaleRole",
      region: "us-east-1",
    });

    clearAwsConnection("user-dev");

    expect(loadAwsConnection("user-dev")).toBeNull();
    expect(getDevSessionKeys()).toEqual({
      accessKey: "AKIAIOSFODNN7EXAMPLE",
      secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
    });
  });

  it("returns normalized metadata even when sessionStorage is blocked by browser privacy settings", () => {
    const blockedStorage: Storage = {
      length: 0,
      clear: () => {
        throw new Error("SecurityError");
      },
      getItem: () => {
        throw new Error("SecurityError");
      },
      key: () => {
        throw new Error("SecurityError");
      },
      removeItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("SecurityError");
      },
    };
    Object.defineProperty(globalThis, "window", {
      value: { sessionStorage: blockedStorage, localStorage: blockedStorage },
      configurable: true,
      writable: true,
    });

    const roleArn = "arn:aws:iam::123456789012:role/TuffAuditRole";
    const saved = saveAwsConnection("user-private", {
      roleArn,
      region: "us-east-2",
      accountAlias: "private-acct",
    });

    expect(saved).toEqual({
      roleArn,
      region: "us-east-2",
      accountAlias: "private-acct",
    });
    expect(loadAwsConnection("user-private")).toBeNull();
    expect(() => clearAwsConnection("user-private")).not.toThrow();
  });
});
