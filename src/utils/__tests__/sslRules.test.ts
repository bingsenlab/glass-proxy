import { describe, expect, it } from "vitest";
import type { SslRulesConfig } from "@/types/ipc";
import {
  canUseWildcardForHost,
  hostMatchesPattern,
  isHostDecrypted,
  isIpLiteral,
  wildcardForHost,
} from "../sslRules";

describe("sslRules utilities", () => {
  it("recognizes IPv4 and IPv6 literals and refuses wildcarding them", () => {
    expect(isIpLiteral("127.0.0.1")).toBe(true);
    expect(isIpLiteral("[::1]:8443")).toBe(true);
    expect(isIpLiteral("api.example.com")).toBe(false);
    expect(canUseWildcardForHost("192.168.1.5")).toBe(false);
    expect(canUseWildcardForHost("co.uk")).toBe(false);
    expect(wildcardForHost("api.shop.co.uk")).toBe("*.shop.co.uk");
    expect(wildcardForHost("v2.api.example.com")).toBe("*.example.com");
  });

  it("applies exact include over wildcard exclude and respects explicit port", () => {
    const rules: SslRulesConfig = {
      mode: "allowlist",
      include_rules: [
        { pattern: "*.example.com", enabled: true },
        { pattern: "special.blocked.io:8443", enabled: true },
      ],
      exclude_rules: [
        { pattern: "*.blocked.io", enabled: true },
        { pattern: "pin.example.com", enabled: true },
      ],
    };

    expect(isHostDecrypted("api.example.com", rules, 443)).toBe(true);
    expect(isHostDecrypted("pin.example.com", rules, 443)).toBe(false);
    expect(isHostDecrypted("other.blocked.io", rules, 443)).toBe(false);
    expect(isHostDecrypted("special.blocked.io", rules, 8443)).toBe(true);
    expect(isHostDecrypted("special.blocked.io", rules, 443)).toBe(false);
    expect(hostMatchesPattern("api.example.com", "*.example.com", 443)).toBe(true);
  });
});
