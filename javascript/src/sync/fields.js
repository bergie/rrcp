// Field token encoding for share index lines and delta headers.
//
// Canonical implementation: python/rrcp/sync/fields.py. Both the §6.1
// index lines (`path=... sha256=...`) and the §6.2 delta headers are
// space-delimited `key=value` token streams. Real-world note vaults
// have spaces and non-ASCII characters in filenames, so values
// containing spaces or quotes are double-quoted with backslash escapes
// (`\` → `\\`, `"` → `\"`), and header lines are UTF-8 encoded. Parsers
// accept both quoted and unquoted tokens.

/**
 * @param {string} value
 * @returns {string}
 */
export function quoteValue(value) {
  const text = String(value);
  if (text === "") return '""';
  if (text.includes(" ") || text.includes('"') || text.includes("\\")) {
    return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  }
  return text;
}

/**
 * Split a header line into `[key, value]` pairs, honoring quotes.
 *
 * @param {string} line
 * @returns {Array<[string, string]>}
 */
export function tokenize(line) {
  /** @type {Array<[string, string]>} */
  const pairs = [];
  let i = 0;
  const length = line.length;
  while (i < length) {
    while (i < length && line[i] === " ") i++;
    if (i >= length) break;
    const eq = line.indexOf("=", i);
    if (eq === -1) {
      throw new Error(
        `malformed token (no '='): ${JSON.stringify(line.slice(i))}`,
      );
    }
    const key = line.slice(i, eq);
    if (!key || key.includes(" ")) {
      throw new Error(`malformed token key: ${JSON.stringify(key)}`);
    }
    i = eq + 1;
    let value;
    if (i < length && line[i] === '"') {
      i++;
      /** @type {string[]} */
      const chars = [];
      for (;;) {
        if (i >= length) {
          throw new Error(`unterminated quoted value: ${JSON.stringify(line)}`);
        }
        const ch = line[i];
        if (ch === "\\" && i + 1 < length) {
          chars.push(line[i + 1]);
          i += 2;
          continue;
        }
        if (ch === '"') {
          i++;
          break;
        }
        chars.push(ch);
        i++;
      }
      value = chars.join("");
    } else {
      const end = line.indexOf(" ", i);
      if (end === -1) {
        value = line.slice(i);
        i = length;
      } else {
        value = line.slice(i, end);
        i = end;
      }
    }
    pairs.push([key, value]);
  }
  return pairs;
}

/**
 * Serialize `[key, value]` pairs into a header line body.
 *
 * @param {Array<[string, string|number]>} pairs
 * @returns {string}
 */
export function formatFields(pairs) {
  return pairs.map(([key, value]) => `${key}=${quoteValue(value)}`).join(" ");
}
