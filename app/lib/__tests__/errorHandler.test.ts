import { describe, expect, it } from "vitest";
import { getPasswordResetErrorMessage } from "../errorHandler";

describe("getPasswordResetErrorMessage", () => {
  it("maps invalid email errors to clear recovery copy", () => {
    expect(getPasswordResetErrorMessage({ code: "auth/invalid-email" })).toBe(
      "Please enter a valid email address."
    );
  });

  it("maps missing email errors to clear recovery copy", () => {
    expect(getPasswordResetErrorMessage({ code: "auth/missing-email" })).toBe(
      "Please enter your email address."
    );
  });

  it("maps rate-limiting errors to password reset copy", () => {
    expect(getPasswordResetErrorMessage({ code: "auth/too-many-requests" })).toBe(
      "Too many password reset requests. Please try again later."
    );
  });

  it("maps network errors by code and message", () => {
    expect(getPasswordResetErrorMessage({ code: "auth/network-request-failed" })).toBe(
      "Network connection error. Please check your internet and try again."
    );
    expect(getPasswordResetErrorMessage(new Error("Network error while contacting server"))).toBe(
      "Network connection error. Please check your internet and try again."
    );
    expect(getPasswordResetErrorMessage(new Error("Request timeout"))).toBe(
      "Request took too long. Please try again."
    );
  });

  it("returns an enumeration-safe generic message for user-not-found and unknown errors", () => {
    const expectedGeneric =
      "Unable to send a password reset email right now. Please try again.";

    const cases: unknown[] = [
      { code: "auth/user-not-found" },
      { code: "auth/internal-error" },
      { code: "auth/operation-not-allowed" },
      new Error("Firebase: Error (auth/user-not-found)."),
      "unexpected string failure",
      null,
      undefined,
    ];

    for (const err of cases) {
      const message = getPasswordResetErrorMessage(err);
      expect(message).toBe(expectedGeneric);
      expect(message.toLowerCase()).not.toContain("not found");
      expect(message.toLowerCase()).not.toContain("no account");
      expect(message.toLowerCase()).not.toContain("incorrect");
    }
  });
});
