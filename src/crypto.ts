const gcmBanner = new TextEncoder().encode("OTSGCM2");
const hkdfInfo = new TextEncoder().encode("ots-gcm-v2");
const gcmSaltSize = 16;
const gcmNonceSize = 12;
const gcmTagSize = 16;
const gcmHeaderSize = gcmBanner.byteLength + gcmSaltSize + gcmNonceSize; // 35 bytes

/**
 * Encrypts binary or UTF-8 plaintext into raw OTSGCM2 binary bytes using HKDF-SHA256 + AES-256-GCM AAD.
 */
async function encBytes(plainData: Uint8Array | string, passphrase: string): Promise<Uint8Array> {
  const plainBytes = typeof plainData === "string"
    ? new TextEncoder().encode(plainData)
    : plainData;

  const outHeader = new Uint8Array(gcmHeaderSize);
  outHeader.set(gcmBanner, 0);

  const salt = outHeader.subarray(gcmBanner.byteLength, gcmBanner.byteLength + gcmSaltSize);
  const nonce = outHeader.subarray(gcmBanner.byteLength + gcmSaltSize, gcmHeaderSize);
  window.crypto.getRandomValues(salt);
  window.crypto.getRandomValues(nonce);

  const aesKey = await deriveAESGCMKey(passphrase, new Uint8Array(salt), "encrypt");
  const encrypted = await window.crypto.subtle.encrypt(
    { additionalData: outHeader, iv: new Uint8Array(nonce), name: "AES-GCM" },
    aesKey,
    new Uint8Array(plainBytes),
  );

  const cipherBytes = new Uint8Array(encrypted);
  const result = new Uint8Array(gcmHeaderSize + cipherBytes.byteLength);
  result.set(outHeader, 0);
  result.set(cipherBytes, gcmHeaderSize);
  return result;
}

/**
 * Decrypts raw binary OTSGCM2 bytes and returns raw decrypted bytes.
 */
async function decBytes(data: Uint8Array, passphrase: string): Promise<Uint8Array> {
  if (data.byteLength < gcmHeaderSize + gcmTagSize || !hasPrefix(data, gcmBanner)) {
    throw new Error("Invalid OTSGCM2 payload header or size");
  }

  const header = data.slice(0, gcmHeaderSize);
  const salt = data.slice(gcmBanner.byteLength, gcmBanner.byteLength + gcmSaltSize);
  const nonce = data.slice(gcmBanner.byteLength + gcmSaltSize, gcmHeaderSize);
  const ciphertext = data.slice(gcmHeaderSize);

  const aesKey = await deriveAESGCMKey(passphrase, salt, "decrypt");
  const decrypted = await window.crypto.subtle.decrypt(
    { additionalData: header, iv: nonce, name: "AES-GCM" },
    aesKey,
    ciphertext,
  );
  return new Uint8Array(decrypted);
}

async function deriveAESGCMKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const baseKey = await window.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return window.crypto.subtle.deriveKey(
    { hash: "SHA-256", info: hkdfInfo, name: "HKDF", salt },
    baseKey,
    { length: 256, name: "AES-GCM" },
    false,
    [usage],
  );
}

function hasPrefix(arr: Uint8Array, prefix: Uint8Array): boolean {
  if (arr.byteLength < prefix.byteLength) return false;
  for (let i = 0; i < prefix.byteLength; i++) {
    if (arr[i] !== prefix[i]) return false;
  }
  return true;
}

export default { decBytes, encBytes };
