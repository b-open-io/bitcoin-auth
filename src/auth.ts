import {
  BSM,
  Hash,
  PrivateKey,
  PublicKey,
  Signature,
  SignedMessage,
  Utils,
} from '@bsv/sdk';

import type { AuthConfig, AuthPayload, AuthToken, VerifyOptions } from './types';

const { toBase64, toArray, toHex } = Utils;

/**
 * Generates an auth token for requests to the faucet API.
 *
 * @param privateKeyWif - The user's WIF-encoded private key.
 * @param requestPath - The full API endpoint path (e.g., /faucet/myfaucet/status).
 * @param body - Optional request body string to include in the signature.
 * @returns A promise that resolves to the Base64 encoded JSON string auth token.
 */
const getAuthTokenBSM = (config: AuthConfig): string => {
  const { privateKeyWif, requestPath, body } = config;
  const bodyEncoding = config.bodyEncoding ?? 'utf8';

  const privateKey = PrivateKey.fromWif(privateKeyWif);
  const pubkey = privateKey.toPublicKey().toString();
  const timestamp = config.timestamp ?? new Date().toISOString();
  const bodyHash = body ? toHex(Hash.sha256(toArray(body, bodyEncoding))) : '';
  const message = `${requestPath}|${timestamp}|${bodyHash}`;
  const signature = BSM.sign(toArray(message), privateKey) as string;

  return `${pubkey}|bsm|${timestamp}|${requestPath}|${signature}`;
};

const getAuthTokenBRC77 = (config: AuthConfig): string => {
  const { privateKeyWif, requestPath, body } = config;
  const bodyEncoding = config.bodyEncoding ?? 'utf8';

  const privateKey = PrivateKey.fromWif(privateKeyWif);
  const pubkey = privateKey.toPublicKey().toString();
  const timestamp = config.timestamp ?? new Date().toISOString();
  const bodyHash = body ? toHex(Hash.sha256(toArray(body, bodyEncoding))) : '';
  const message = toArray(`${requestPath}|${timestamp}|${bodyHash}`);
  const signature = toBase64(SignedMessage.sign(message, privateKey));
  return `${pubkey}|brc77|${timestamp}|${requestPath}|${signature}`;
};

/**
 * Generates an auth token for requests to bitcoin-auth APIs
 *
 * @param config - The configuration for generating an authentication token.
 * @returns A promise that resolves to the Base64 encoded JSON string auth token.
 */
const getAuthToken = (config: AuthConfig): string => {
  // Apply defaults for scheme and bodyEncoding before passing to specific functions
  const effectiveConfig: Omit<Required<Omit<AuthConfig, 'body' | 'timestamp'>>, 'scheme' | 'bodyEncoding'> & AuthConfig = {
    ...config,
    scheme: config.scheme ?? 'brc77',
    bodyEncoding: config.bodyEncoding ?? 'utf8',
    // timestamp will be handled by getAuthTokenBSM/BRC77 if undefined
  };

  if (effectiveConfig.scheme === 'bsm') {
    return getAuthTokenBSM(effectiveConfig);
  }
  return getAuthTokenBRC77(effectiveConfig);
};

/**
 * Verifies an authentication token against a target payload.
 *
 * @param token - The Base64 encoded authentication token string.
 * @param target - The target payload containing the request path, timestamp, and optional body we want to verify against.
 * @param timePad - The time padding in minutes. Defaults to 5 minutes.
 * @returns `true` if the token is valid, otherwise `false`.
 */
const verifyAuthTokenBSM = (
  parsedToken: AuthToken,
  target: AuthPayload,
  bodyEncoding: 'hex' | 'base64' | 'utf8' = 'utf8',
): boolean => {
  try {
    const { pubkey, timestamp, requestPath, signature } = parsedToken;
    const bodyHash = target.body
      ? toHex(Hash.sha256(toArray(target.body, bodyEncoding)))
      : '';
    const message = `${requestPath}|${timestamp}|${bodyHash}`;
    const sig = Signature.fromCompact(signature, 'base64');
    const publicKey = PublicKey.fromString(pubkey);
    return BSM.verify(toArray(message), sig, publicKey);
  } catch {
    return false;
  }
};

/**
 * Parses a BSM token payload into a structured object.
 *
 * @param token - The Base64 encoded BSM token string.
 * @returns A structured object containing the parsed token payload.
 */
const parseAuthToken = (token: string): AuthToken | null => {
  const parts = token.split('|');
  if (parts.length !== 5) {
    return null; // Invalid structure
  }
  const [pubkey, scheme, timestamp, requestPath, signature] = parts;
  if (scheme !== 'bsm' && scheme !== 'brc77') {
    return null; // Invalid scheme
  }
  // Note: AuthToken in types.ts should include all these fields, including scheme
  return {
    pubkey,
    scheme,
    timestamp,
    requestPath,
    signature,
  };
};

const verifyPreRequisites = (
  parsedToken: AuthToken,
  target: AuthPayload,
  timePad = 5,
): boolean => {
  const payloadTimestamp = new Date(parsedToken.timestamp);
  const targetTime = new Date(target.timestamp);
  targetTime.setMinutes(targetTime.getMinutes() + timePad);
  if (payloadTimestamp > targetTime) {
    return false;
  }
  if (parsedToken.requestPath !== target.requestPath) {
    return false;
  }

  try {
    const publicKey = PublicKey.fromString(parsedToken.pubkey);
    if (!publicKey) {
      return false;
    }
  } catch (error) {
    return false;
  }
  return true;
};

const verifyAuthToken = (
  token: string,
  target: AuthPayload,
  timePad = 5,
  bodyEncoding: 'hex' | 'base64' | 'utf8' = 'utf8',
  options: VerifyOptions = {},
): boolean => {
  const parsedToken = parseAuthToken(token);
  if (!parsedToken) {
    return false; // Token is malformed or has an invalid scheme
  }

  if (options.maxAgeMinutes !== undefined) {
    const age = Math.abs(
      Date.now() - new Date(parsedToken.timestamp).getTime(),
    );
    if (!(age <= options.maxAgeMinutes * 60_000)) {
      return false;
    }
  }

  if (!verifyPreRequisites(parsedToken, target, timePad)) {
    return false;
  }

  if (parsedToken.scheme === 'bsm') {
    return verifyAuthTokenBSM(parsedToken, target, bodyEncoding);
  }

  // If not 'bsm', it must be 'brc77' due to parseAuthToken validation
  return verifyAuthTokenBRC77(parsedToken, target, bodyEncoding);
};

// The signer inside the signature must be the key the token names. Compared here
// so it holds on every SDK version.
const BRC77_VERSION_BYTES = 4;
const BRC77_SIGNER_BYTES = 33;

const signerOf = (signedMessage: number[]): string | null => {
  if (signedMessage.length < BRC77_VERSION_BYTES + BRC77_SIGNER_BYTES) {
    return null;
  }
  return toHex(
    signedMessage.slice(
      BRC77_VERSION_BYTES,
      BRC77_VERSION_BYTES + BRC77_SIGNER_BYTES,
    ),
  );
};

const verifyAuthTokenBRC77 = (
  parsedToken: AuthToken,
  target: AuthPayload,
  bodyEncoding: 'hex' | 'base64' | 'utf8' = 'utf8',
): boolean => {
  try {
    const { pubkey, timestamp, requestPath, signature } = parsedToken;
    const bodyHash = target.body
      ? toHex(Hash.sha256(toArray(target.body, bodyEncoding)))
      : '';
    const messageToVerify = toArray(`${requestPath}|${timestamp}|${bodyHash}`);
    const signedMessage = toArray(signature, 'base64');
    const named = PublicKey.fromString(pubkey).encode(true, 'hex') as string;
    if (signerOf(signedMessage) !== named) {
      return false;
    }
    // Newer SDKs also check the signer themselves; this is in addition to the
    // comparison above, never instead of it. Verified by the signer alone: a
    // signature meant for one verifier does not authenticate a request.
    return SignedMessage.verify(messageToVerify, signedMessage, undefined, {
      expectedSigner: named,
    });
  } catch {
    return false;
  }
};

export {
  getAuthToken,
  verifyAuthToken,
  getAuthTokenBSM,
  verifyAuthTokenBSM,
  getAuthTokenBRC77,
  verifyAuthTokenBRC77,
  parseAuthToken,
};
