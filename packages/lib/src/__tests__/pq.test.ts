import { generateAgreementKey, generateSigningKey, mlsSigningKey, open, seal, signBytes, verifyBytes } from '../crypto';
import { b64u, fromB64u, utf8 } from '../encoding';

describe('post-quantum suite', () => {
  it('signs with both algorithms and needs both to verify', () => {
    const key = generateSigningKey();
    const data = utf8('hello');
    const signature = signBytes(key, data);
    expect(verifyBytes(key.publicKey, data, signature)).toBe(true);
    expect(verifyBytes(key.publicKey, utf8('hellO'), signature)).toBe(false);

    const raw = fromB64u(signature);
    const brokenEd = Buffer.from(raw);
    brokenEd[5] ^= 1;
    const brokenMl = Buffer.from(raw);
    brokenMl[100] ^= 1;
    expect(verifyBytes(key.publicKey, data, b64u(brokenEd))).toBe(false);
    expect(verifyBytes(key.publicKey, data, b64u(brokenMl))).toBe(false);
  });

  it('refuses an unknown suite, a short key and a short signature', () => {
    const key = generateSigningKey();
    const signature = signBytes(key, utf8('x'));
    const other = Buffer.from(fromB64u(key.publicKey));
    other[0] = 9;
    expect(verifyBytes(b64u(other), utf8('x'), signature)).toBe(false);
    expect(verifyBytes(key.publicKey, utf8('x'), b64u(fromB64u(signature).subarray(0, 100)))).toBe(false);
    expect(verifyBytes('AQ', utf8('x'), signature)).toBe(false);
  });

  it('has the documented sizes', () => {
    const key = generateSigningKey();
    expect(fromB64u(key.publicKey).length).toBe(1 + 32 + 1312);
    expect(fromB64u(signBytes(key, utf8('x'))).length).toBe(1 + 64 + 2420);
    expect(fromB64u(generateAgreementKey().publicKey).length).toBe(1 + 1216);
    expect(fromB64u(mlsSigningKey(key).publicKey).length).toBe(1312);
  });

  it('seals to an X-Wing key and only that key opens it', async () => {
    const recipient = generateAgreementKey();
    const sealed = await seal(recipient.publicKey, utf8('secret'), 'test');
    expect(fromB64u(sealed.enc).length).toBe(1120);
    expect((await open(recipient, sealed, 'test')).toString()).toBe('secret');
    await expect(open(generateAgreementKey(), sealed, 'test')).rejects.toThrow();
    await expect(open(recipient, sealed, 'other')).rejects.toThrow();
  });
});
