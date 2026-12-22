import { describe, expect, it } from "bun:test";
import { PrivateKey, SignedMessage, Hash, Utils } from "@bsv/sdk";
import { getAuthToken, parseAuthToken, verifyAuthToken } from "../src/index";
import { verifyAuthTokenBRC77 } from "../src/auth";

const { toArray, toBase64, toHex } = Utils;

const path = "/api/thing";
const body = JSON.stringify({ a: 1 });

const keyOf = (key: PrivateKey) => key.toPublicKey().toString();

/** A request target for the same path and time as a token. */
const targetFor = (token: string, withBody: boolean) => {
  const parsed = parseAuthToken(token);
  if (!parsed) throw new Error("fixture token did not parse");
  return {
    requestPath: parsed.requestPath,
    timestamp: parsed.timestamp,
    ...(withBody ? { body } : {}),
  };
};

/** The same signed message, naming another key. */
const renamed = (token: string, publicKey: string) => {
  const parts = token.split("|");
  parts[0] = publicKey;
  return parts.join("|");
};

/** A BRC-77 token signed by `signer` that names `named`. */
const signedBy = (
  signer: PrivateKey,
  named: string,
  withBody: boolean,
  verifier?: ReturnType<PrivateKey["toPublicKey"]>,
) => {
  const timestamp = new Date().toISOString();
  const bodyHash = withBody ? toHex(Hash.sha256(toArray(body, "utf8"))) : "";
  const message = toArray(`${path}|${timestamp}|${bodyHash}`);
  const signature = toBase64(SignedMessage.sign(message, signer, verifier));
  return `${named}|brc77|${timestamp}|${path}|${signature}`;
};

for (const withBody of [false, true]) {
  const label = withBody ? "with a body" : "without a body";

  describe(`token naming the signer, ${label}`, () => {
    const alice = PrivateKey.fromRandom();
    const bob = PrivateKey.fromRandom();
    const make = (scheme: "brc77" | "bsm", key = alice) =>
      getAuthToken({
        privateKeyWif: key.toWif(),
        requestPath: path,
        scheme,
        ...(withBody ? { body } : {}),
      });

    for (const scheme of ["brc77", "bsm"] as const) {
      it(`${scheme}: the signer's own token verifies`, () => {
        const token = make(scheme);
        expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(true);
      });

      it(`${scheme}: a token renamed to another key is refused`, () => {
        const token = renamed(make(scheme), keyOf(bob));
        expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(false);
      });
    }

    it("brc77: a token signed by one key that names another key is refused", () => {
      const token = signedBy(bob, keyOf(alice), withBody);
      expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(false);
      expect(
        verifyAuthTokenBRC77(
          parseAuthToken(token) as never,
          targetFor(token, withBody),
        ),
      ).toBe(false);
    });

    it("brc77: the same signature naming its own signer is accepted", () => {
      const token = signedBy(bob, keyOf(bob), withBody);
      expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(true);
    });

    it("brc77: a signature meant for one verifier does not authenticate a request", () => {
      const verifier = PrivateKey.fromRandom();
      const token = signedBy(
        alice,
        keyOf(alice),
        withBody,
        verifier.toPublicKey(),
      );
      expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(false);
    });

    it("brc77: a designated-verifier signature by another key naming someone else is refused", () => {
      const verifier = PrivateKey.fromRandom();
      const token = signedBy(
        bob,
        keyOf(alice),
        withBody,
        verifier.toPublicKey(),
      );
      expect(verifyAuthToken(token, targetFor(token, withBody))).toBe(false);
    });

    it("brc77: the named key is compared as a key, not as text", () => {
      const token = make("brc77");
      const upper = renamed(token, keyOf(alice).toUpperCase());
      expect(verifyAuthToken(upper, targetFor(upper, withBody))).toBe(true);
    });
  });
}

describe("malformed input is false, never a throw", () => {
  const alice = PrivateKey.fromRandom();
  const good = getAuthToken({
    privateKeyWif: alice.toWif(),
    requestPath: path,
    scheme: "brc77",
  });
  const target = targetFor(good, false);
  const parts = good.split("|");
  const withSignature = (signature: string) =>
    [...parts.slice(0, 4), signature].join("|");

  const cases: Record<string, string> = {
    "empty signature": withSignature(""),
    "not base64": withSignature("!!!not base64!!!"),
    "too short to hold a signer": withSignature(toBase64([1, 2, 3])),
    "truncated signature": withSignature(parts[4].slice(0, 20)),
    "truncated after the signer": withSignature(
      toBase64(toArray(parts[4], "base64").slice(0, 40)),
    ),
    "wrong version": withSignature(
      toBase64([0, 0, 0, 0, ...toArray(parts[4], "base64").slice(4)]),
    ),
    "named key is not a key": renamed(good, "nothex"),
    "named key is empty": renamed(good, ""),
    "not a token": "garbage",
    "empty token": "",
  };

  for (const [name, token] of Object.entries(cases)) {
    it(name, () => {
      expect(() => verifyAuthToken(token, target)).not.toThrow();
      expect(verifyAuthToken(token, target)).toBe(false);
    });
  }

  it("malformed bsm signature", () => {
    const token = `${keyOf(alice)}|bsm|${parts[2]}|${path}|AAAA`;
    expect(() => verifyAuthToken(token, target)).not.toThrow();
    expect(verifyAuthToken(token, target)).toBe(false);
  });
});

describe("maxAgeMinutes", () => {
  const key = PrivateKey.fromRandom();
  const at = (minutesAgo: number) => {
    const timestamp = new Date(Date.now() - minutesAgo * 60_000).toISOString();
    const token = getAuthToken({
      privateKeyWif: key.toWif(),
      requestPath: path,
      timestamp,
    });
    return { token, target: { requestPath: path, timestamp } };
  };

  it("does not expire a token by default", () => {
    const { token, target } = at(60);
    expect(verifyAuthToken(token, target)).toBe(true);
  });

  it("accepts a token inside the age", () => {
    const { token, target } = at(2);
    expect(verifyAuthToken(token, target, 5, "utf8", { maxAgeMinutes: 5 })).toBe(true);
  });

  it("refuses an old token", () => {
    const { token, target } = at(10);
    expect(verifyAuthToken(token, target, 5, "utf8", { maxAgeMinutes: 5 })).toBe(false);
  });

  it("refuses a token dated in the future", () => {
    const { token, target } = at(-10);
    expect(verifyAuthToken(token, target, 60, "utf8", { maxAgeMinutes: 5 })).toBe(false);
  });

  it("refuses a timestamp that is not a date", () => {
    const { token, target } = at(0);
    const broken = token.split("|");
    broken[2] = "not a date";
    expect(
      verifyAuthToken(broken.join("|"), { ...target, timestamp: "not a date" }, 5, "utf8", { maxAgeMinutes: 5 }),
    ).toBe(false);
  });
});
