import { describe, expect, test } from "vitest";
import { GATEWAY_CLIENT_IDS, GATEWAY_CLIENT_MODES } from "../../protocol/client-info.js";
import type { ConnectParams } from "../../protocol/index.js";
import {
  evaluateMissingDeviceIdentity,
  isTrustedProxyControlUiOperatorAuth,
  resolveControlUiAuthPolicy,
  shouldSkipBackendSelfPairing,
  shouldSkipControlUiPairing,
} from "./connect-policy.js";

describe("ws connect policy", () => {
  test("resolves control-ui auth policy", () => {
    const bypass = resolveControlUiAuthPolicy({
      isControlUi: true,
      controlUiConfig: { dangerouslyDisableDeviceAuth: true },
      deviceRaw: {
        id: "dev-1",
        publicKey: "pk",
        signature: "sig",
        signedAt: Date.now(),
        nonce: "nonce-1",
      },
    });
    expect(bypass.allowBypass).toBe(true);
    expect(bypass.device).toBeNull();

    const regular = resolveControlUiAuthPolicy({
      isControlUi: false,
      controlUiConfig: { dangerouslyDisableDeviceAuth: true },
      deviceRaw: {
        id: "dev-2",
        publicKey: "pk",
        signature: "sig",
        signedAt: Date.now(),
        nonce: "nonce-2",
      },
    });
    expect(regular.allowBypass).toBe(false);
    expect(regular.device?.id).toBe("dev-2");
  });

  test("evaluates missing-device decisions", () => {
    const policy = resolveControlUiAuthPolicy({
      isControlUi: false,
      controlUiConfig: undefined,
      deviceRaw: null,
    });

    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: true,
        role: "node",
        isControlUi: false,
        controlUiAuthPolicy: policy,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: false,
      }).kind,
    ).toBe("allow");

    const controlUiStrict = resolveControlUiAuthPolicy({
      isControlUi: true,
      controlUiConfig: { allowInsecureAuth: true, dangerouslyDisableDeviceAuth: false },
      deviceRaw: null,
    });
    // Remote Control UI with allowInsecureAuth -> still rejected.
    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: true,
        controlUiAuthPolicy: controlUiStrict,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: false,
      }).kind,
    ).toBe("reject-control-ui-insecure-auth");

    // Local Control UI with allowInsecureAuth -> allowed.
    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: true,
        controlUiAuthPolicy: controlUiStrict,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: true,
      }).kind,
    ).toBe("allow");

    // Control UI without allowInsecureAuth, even on localhost -> rejected.
    const controlUiNoInsecure = resolveControlUiAuthPolicy({
      isControlUi: true,
      controlUiConfig: { dangerouslyDisableDeviceAuth: false },
      deviceRaw: null,
    });
    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: true,
        controlUiAuthPolicy: controlUiNoInsecure,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: true,
      }).kind,
    ).toBe("reject-control-ui-insecure-auth");

    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: false,
        controlUiAuthPolicy: policy,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: false,
      }).kind,
    ).toBe("allow");

    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: false,
        controlUiAuthPolicy: policy,
        trustedProxyAuthOk: false,
        sharedAuthOk: false,
        authOk: false,
        hasSharedAuth: true,
        isLocalClient: false,
      }).kind,
    ).toBe("reject-unauthorized");

    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "node",
        isControlUi: false,
        controlUiAuthPolicy: policy,
        trustedProxyAuthOk: false,
        sharedAuthOk: true,
        authOk: true,
        hasSharedAuth: true,
        isLocalClient: false,
      }).kind,
    ).toBe("reject-device-required");

    // Trusted-proxy authenticated Control UI should bypass device-identity gating.
    expect(
      evaluateMissingDeviceIdentity({
        hasDeviceIdentity: false,
        role: "operator",
        isControlUi: true,
        controlUiAuthPolicy: controlUiNoInsecure,
        trustedProxyAuthOk: true,
        sharedAuthOk: false,
        authOk: true,
        hasSharedAuth: false,
        isLocalClient: false,
      }).kind,
    ).toBe("allow");
  });

  test("pairing bypass requires control-ui bypass + shared auth (or trusted-proxy auth)", () => {
    const bypass = resolveControlUiAuthPolicy({
      isControlUi: true,
      controlUiConfig: { dangerouslyDisableDeviceAuth: true },
      deviceRaw: null,
    });
    const strict = resolveControlUiAuthPolicy({
      isControlUi: true,
      controlUiConfig: undefined,
      deviceRaw: null,
    });
    expect(shouldSkipControlUiPairing(bypass, true, false)).toBe(true);
    expect(shouldSkipControlUiPairing(bypass, false, false)).toBe(false);
    expect(shouldSkipControlUiPairing(strict, true, false)).toBe(false);
    expect(shouldSkipControlUiPairing(strict, false, true)).toBe(true);
  });

  test("trusted-proxy control-ui bypass only applies to operator + trusted-proxy auth", () => {
    const cases: Array<{
      role: "operator" | "node";
      authMode: string;
      authOk: boolean;
      authMethod: string | undefined;
      expected: boolean;
    }> = [
      {
        role: "operator",
        authMode: "trusted-proxy",
        authOk: true,
        authMethod: "trusted-proxy",
        expected: true,
      },
      {
        role: "node",
        authMode: "trusted-proxy",
        authOk: true,
        authMethod: "trusted-proxy",
        expected: false,
      },
      {
        role: "operator",
        authMode: "token",
        authOk: true,
        authMethod: "token",
        expected: false,
      },
      {
        role: "operator",
        authMode: "trusted-proxy",
        authOk: false,
        authMethod: "trusted-proxy",
        expected: false,
      },
    ];

    for (const tc of cases) {
      expect(
        isTrustedProxyControlUiOperatorAuth({
          isControlUi: true,
          role: tc.role,
          authMode: tc.authMode,
          authOk: tc.authOk,
          authMethod: tc.authMethod,
        }),
      ).toBe(tc.expected);
    }
  });

  test("backend self-pairing skip requires trusted local backend handshake conditions", () => {
    const makeConnectParams = (
      clientId: ConnectParams["client"]["id"],
      mode: ConnectParams["client"]["mode"],
    ): ConnectParams => ({
      client: {
        id: clientId,
        mode,
        version: "1.0.0",
        platform: "node",
      },
      minProtocol: 1,
      maxProtocol: 1,
    });

    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(true);

    // Remote backend client with valid shared-secret auth is now trusted (gateway.mode=remote support).
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(true);

    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: true,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(false);

    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "token",
      }),
    ).toBe(false);

    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "trusted-proxy",
      }),
    ).toBe(false);

    // Backend client authenticated via verified Tailscale identity is trusted via authOk,
    // not sharedAuthOk (sharedAuthOk stays false for tailscale per auth-context.ts).
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "tailscale",
      }),
    ).toBe(true);

    // Remote backend client over Tailscale is also trusted.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "tailscale",
      }),
    ).toBe(true);

    // Tailscale with authOk=false is rejected.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "tailscale",
      }),
    ).toBe(false);

    // Browser-origin Tailscale backend connection is still rejected.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: true,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "tailscale",
      }),
    ).toBe(false);

    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams("webchat", GATEWAY_CLIENT_MODES.BACKEND),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(false);

    // auth.mode="none": local backend client with no browser origin is trusted even without a
    // shared secret, because there is no secret to verify.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "none",
      }),
    ).toBe(true);

    // auth.mode="none" with remote client is still rejected (isLocalClient=false).
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "none",
      }),
    ).toBe(false);

    // Backend client authenticating via device-token is trusted via authOk, not sharedAuthOk
    // (sharedAuthOk stays false for device-token in the WS flow per auth-context.ts).
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "device-token",
      }),
    ).toBe(true);

    // device-token with authOk=false is rejected.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "device-token",
      }),
    ).toBe(false);

    // bootstrap-token should also count as a trusted backend authOk method so
    // first-time paired sessions can still use internal inter_session delivery.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "bootstrap-token",
      }),
    ).toBe(true);

    // Remote device-token backend client is trusted when authOk=true.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "device-token",
      }),
    ).toBe(true);

    // Remote bootstrap-token backend client is trusted when authOk=true.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "bootstrap-token",
      }),
    ).toBe(true);

    // Remote backend client (gateway.mode=remote) with valid shared-secret auth is trusted.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: false,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(true);

    // Remote backend client with browser origin header is still rejected.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: true,
        sharedAuthOk: true,
        authOk: true,
        authMethod: "token",
      }),
    ).toBe(false);

    // Browser-origin device-token / bootstrap-token backend connections are also rejected.
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: true,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "device-token",
      }),
    ).toBe(false);
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: false,
        hasBrowserOriginHeader: true,
        sharedAuthOk: false,
        authOk: true,
        authMethod: "bootstrap-token",
      }),
    ).toBe(false);

    // auth.mode="none" with browser origin header is still rejected (hasBrowserOriginHeader=true).
    expect(
      shouldSkipBackendSelfPairing({
        connectParams: makeConnectParams(
          GATEWAY_CLIENT_IDS.GATEWAY_CLIENT,
          GATEWAY_CLIENT_MODES.BACKEND,
        ),
        isLocalClient: true,
        hasBrowserOriginHeader: true,
        sharedAuthOk: false,
        authOk: false,
        authMethod: "none",
      }),
    ).toBe(false);
  });
});
