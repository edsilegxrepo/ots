/**
 * Converts number of bytes into human format (524288 -> "512.0 KiB")
 * @param {number} bytes Byte amount to convert into human readable format
 * @returns string
 */
function bytesToHuman(bytes: number): string {
  for (const t of [
    { thresh: 1024 * 1024, unit: "MiB" },
    { thresh: 1024, unit: "KiB" },
  ]) {
    if (bytes > t.thresh) {
      return `${(bytes / t.thresh).toFixed(1)} ${t.unit}`;
    }
  }

  return `${bytes} B`;
}

/**
 * Validates that a URL uses an explicit http/https scheme or a single-slash relative path.
 */
function isSafeURL(raw: string): boolean {
  const trimmed = (raw || "").trim();
  if (!trimmed) {
    return false;
  }
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    return true;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Returns a trimmed safe URL or a safe fallback when the scheme is disallowed.
 */
function sanitizeURL(raw: string, fallback = "#"): string {
  return isSafeURL(raw) ? raw.trim() : fallback;
}

/**
 * Escapes HTML metacharacters for safe interpolation inside HTML strings.
 */
function escapeHTML(raw: string): string {
  return (raw || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Strips path separators, traversal segments, drive prefixes, and control characters
 * from an attachment filename before placing it inside a ZIP archive.
 */
function sanitizeArchiveFilename(rawName: string, index: number, usedNames: Set<string>): string {
  const stripped = (rawName || "")
    .replace(/\\/g, "/")
    .split("/")
    .pop() || "";
  const base = [...stripped]
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f;
    })
    .join("")
    .replace(/^[A-Za-z]:/, "")
    .trim();

  let safe = base;
  if (!safe || safe === "." || safe === ".." || safe === "SHA256SUMS") {
    safe = `attachment-${index + 1}`;
  }

  let candidate = safe;
  let counter = 2;
  while (usedNames.has(candidate)) {
    candidate = `${counter}-${safe}`;
    counter += 1;
  }
  usedNames.add(candidate);
  return candidate;
}

/**
 * Generates a cryptographically strong unbiased random alphanumeric passphrase
 * via rejection sampling over window.crypto.getRandomValues.
 */
function generatePassphrase(length = 32): string {
  const charset = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const limit = Math.floor(256 / charset.length) * charset.length;
  let pass = "";
  while (pass.length < length) {
    const values = window.crypto.getRandomValues(new Uint8Array(length));
    for (const n of values) {
      if (n >= limit) continue;
      pass += charset[n % charset.length];
      if (pass.length === length) break;
    }
  }
  return pass;
}

export { bytesToHuman, escapeHTML, generatePassphrase, isSafeURL, sanitizeArchiveFilename, sanitizeURL };
