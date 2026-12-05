import type { KeyObject } from 'node:crypto';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';
import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core';
import { XWing } from '@hpke/hybridkem-x-wing';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { b64u, canonicalJson, fromB64u, utf8 } from './encoding';

/**
 * Keys and signatures are suite-tagged: the first byte names the algorithm set, so a later suite can be added
 * without ambiguity (Section 3.9). Suite 1 is hybrid: Ed25519 and ML-DSA-44 (FIPS 204) sign every message and
 * both must verify; X-Wing (ML-KEM-768 with X25519) agrees keys.
 *
 * A key pair is `{publicKey, privateKey}` as base64url. A signing public key is `0x01 || ed25519(32) ||
 * ml-dsa-44(1312)`; the private key is the two 32-byte seeds. An agreement public key is `0x01 || x-wing(1216)`;
 * its private key is the 32-byte X-Wing seed.
 */
export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export interface Ciphertext {
  iv: string;
  ct: string;
}

/** An HPKE (RFC 9180) base-mode ciphertext: the encapsulated key and the sealed bytes. */
export interface Sealed {
  enc: string;
  ct: string;
}

export const SUITE_HYBRID = 1;
const ED_PUBLIC = 32;
const ML_DSA_PUBLIC = 1312;
const ML_DSA_SIGNATURE = 2420;
const ED_SIGNATURE = 64;
const SEED = 32;

/** PKCS#8 and SPKI prefixes that wrap a raw Ed25519 key for node:crypto. */
const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const edPrivate = (seed: Uint8Array): KeyObject =>
  createPrivateKey({ key: Buffer.concat([ED_PKCS8, seed]), format: 'der', type: 'pkcs8' });
const edPublic = (raw: Uint8Array): KeyObject =>
  createPublicKey({ key: Buffer.concat([ED_SPKI, raw]), format: 'der', type: 'spki' });

/** Generate a signing key pair (suite 1). */
export function generateSigningKey(): KeyPair {
  const edSeed = randomBytes(SEED);
  const mlSeed = randomBytes(SEED);
  const edRaw = edPrivate(edSeed).export({ format: 'jwk' }).x as string;
  const ml = ml_dsa44.keygen(mlSeed);
  return {
    publicKey: b64u(Buffer.concat([Buffer.from([SUITE_HYBRID]), fromB64u(edRaw), ml.publicKey])),
    privateKey: b64u(Buffer.concat([edSeed, mlSeed])),
  };
}

/** Split a signing public key into its parts, or throw on an unknown suite or wrong length. */
function splitSigning(publicKey: string): { ed: Buffer; ml: Buffer } {
  const bytes = fromB64u(publicKey);
  if (bytes[0] !== SUITE_HYBRID) throw new Error('unknown signature suite');
  if (bytes.length !== 1 + ED_PUBLIC + ML_DSA_PUBLIC) throw new Error('signing key has the wrong length');
  return { ed: bytes.subarray(1, 1 + ED_PUBLIC), ml: bytes.subarray(1 + ED_PUBLIC) };
}

/** The ML-DSA-44 half of a signing key, which is the leaf signature key MLS uses for this client. */
export const mlsSigningKey = (key: KeyPair): { privateKey: string; publicKey: string } => ({
  privateKey: b64u(fromB64u(key.privateKey).subarray(SEED)),
  publicKey: mlsPublicKey(key.publicKey),
});
export const mlsPublicKey = (publicKey: string): string => b64u(splitSigning(publicKey).ml);

/**
 * Sign with both algorithms. The ML-DSA signature is the deterministic variant of FIPS 204 with a fixed context string,
 * so signing the same bytes twice gives the same signature, as Ed25519 does; hashes of signed objects rely on that.
 */
export function signBytes(key: KeyPair, data: Uint8Array): string {
  const seeds = fromB64u(key.privateKey);
  const ed = sign(null, data, edPrivate(seeds.subarray(0, SEED)));
  const ml = ml_dsa44.sign(data, expandedSecret(seeds.subarray(SEED)), { context: ML_CONTEXT, extraEntropy: false });
  return b64u(Buffer.concat([Buffer.from([SUITE_HYBRID]), ed, ml]));
}

/** True only if both signatures verify. Any malformed input is a false, never a throw. */
export function verifyBytes(publicKey: string, data: Uint8Array, signature: string): boolean {
  try {
    const { ed, ml } = splitSigning(publicKey);
    const raw = fromB64u(signature);
    if (raw[0] !== SUITE_HYBRID || raw.length !== 1 + ED_SIGNATURE + ML_DSA_SIGNATURE) return false;
    const edOk = verify(null, data, edPublic(ed), raw.subarray(1, 1 + ED_SIGNATURE));
    const mlOk = ml_dsa44.verify(raw.subarray(1 + ED_SIGNATURE), data, ml, { context: ML_CONTEXT });
    return edOk && mlOk;
  } catch {
    return false;
  }
}

const ML_CONTEXT = utf8('signet v0');

/** Expanding an ML-DSA seed costs about 30 ms, so a signer keeps the expanded key for the seeds it uses. */
const expanded = new Map<string, Uint8Array>();
function expandedSecret(seed: Uint8Array): Uint8Array {
  const id = Buffer.from(seed).toString('base64');
  let secret = expanded.get(id);
  if (!secret) {
    secret = ml_dsa44.keygen(seed).secretKey;
    if (expanded.size >= 64) expanded.delete(expanded.keys().next().value as string);
    expanded.set(id, secret);
  }
  return secret;
}

export const signJson = (key: KeyPair, value: unknown): string => signBytes(key, utf8(canonicalJson(value)));
export const verifyJson = (publicKey: string, value: unknown, signature: string): boolean =>
  verifyBytes(publicKey, utf8(canonicalJson(value)), signature);

/** Generate an agreement key pair (X-Wing, suite 1). The public key is derived with the same code HPKE uses. */
export function generateAgreementKey(): KeyPair {
  const seed = randomBytes(SEED);
  return { publicKey: b64u(Buffer.concat([Buffer.from([SUITE_HYBRID]), xwing.keygen(seed).publicKey])), privateKey: b64u(seed) };
}

const agreementPublic = (publicKey: string): Buffer => {
  const bytes = fromB64u(publicKey);
  if (bytes[0] !== SUITE_HYBRID) throw new Error('unknown key agreement suite');
  return bytes.subarray(1);
};

/** AES-256-GCM with a random 96-bit nonce; the tag is appended to the ciphertext. */
export function encrypt(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Ciphertext {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { iv: b64u(iv), ct: b64u(ct) };
}

export function decrypt(key: Uint8Array, { iv, ct }: Ciphertext, aad: Uint8Array): Buffer {
  const raw = fromB64u(ct);
  const decipher = createDecipheriv('aes-256-gcm', key, fromB64u(iv));
  decipher.setAAD(aad);
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
}

/** X-Wing (ML-KEM-768 and X25519), HKDF-SHA256, AES-256-GCM. */
const hpke = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });

/** HPKE base-mode single-shot encryption to an X25519 public key. `info` binds the ciphertext to its purpose. */
/** Sealed payloads are padded to a multiple of this many bytes, so their size says little (Section 7.3). */
export const SEAL_PAD = 1024;

/** A 4-byte big-endian length, the payload, and zero bytes up to a multiple of `SEAL_PAD`. */
export function padPlaintext(plaintext: Uint8Array): Buffer {
  const total = Math.ceil((4 + plaintext.length) / SEAL_PAD) * SEAL_PAD;
  const padded = Buffer.alloc(total);
  padded.writeUInt32BE(plaintext.length, 0);
  Buffer.from(plaintext).copy(padded, 4);
  return padded;
}

/** Undo `padPlaintext`. Refuses a length larger than the plaintext, a wrong total size, or a non-zero padding byte. */
export function unpadPlaintext(padded: Uint8Array): Buffer {
  const buffer = Buffer.from(padded);
  if (buffer.length < SEAL_PAD || buffer.length % SEAL_PAD !== 0) throw new Error('sealed payload is not padded');
  const length = buffer.readUInt32BE(0);
  if (length > buffer.length - 4) throw new Error('sealed payload names a length larger than itself');
  if (buffer.subarray(4 + length).some((byte) => byte !== 0)) throw new Error('sealed payload has non-zero padding');
  return buffer.subarray(4, 4 + length);
}

export async function seal(recipient: string, plaintext: Uint8Array, info: string): Promise<Sealed> {
  const recipientPublicKey = await hpke.kem.deserializePublicKey(agreementPublic(recipient));
  const { enc, ct } = await hpke.seal({ recipientPublicKey, info: utf8(info) }, padPlaintext(plaintext));
  return { enc: b64u(new Uint8Array(enc)), ct: b64u(new Uint8Array(ct)) };
}

export async function open(mine: KeyPair, sealed: Sealed, info: string): Promise<Buffer> {
  const recipientKey = await hpke.kem.deserializePrivateKey(fromB64u(mine.privateKey));
  const plaintext = await hpke.open({ recipientKey, enc: fromB64u(sealed.enc), info: utf8(info) }, fromB64u(sealed.ct));
  return unpadPlaintext(new Uint8Array(plaintext));
}

export const sha256 = (data: Uint8Array | string): string =>
  `sha256:${createHash('sha256').update(data).digest('base64url')}`;
export const sha256Bytes = (...parts: Uint8Array[]): Buffer => {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
};
export const randomId = (prefix: string): string => `${prefix}_${randomBytes(12).toString('base64url')}`;
export const randomSecret = (): Buffer => randomBytes(32);

/** What a DNS `dk` field holds: the b64u SHA-256 of the domain's signing public key, which is too large for DNS (Section 6.3). */
export const domainKeyPin = (publicKey: string): string => b64u(sha256Bytes(fromB64u(publicKey)));
