// Browser-safe path helpers for adapter-namespace roots.
//
// Share-relative paths are POSIX-style strings and always validated
// (no leading /, no .. segments), so joining is safe string work —
// `node:path` stays out of the portable modules. The Node FS adapter
// may normalize for its platform.

/**
 * @param {...string} parts
 * @returns {string}
 */
export function joinPath(...parts) {
  const joined = parts.filter((part) => part !== "" && part != null).join("/");
  return joined.replace(/\/{2,}/g, "/");
}

/**
 * @param {string} path
 * @returns {string} directory portion, '' when there is none
 */
export function dirnamePath(path) {
  const idx = path.lastIndexOf("/");
  return idx === -1 ? "" : path.slice(0, idx);
}

/**
 * @param {string} path
 * @returns {{ stem: string, ext: string }}
 */
export function splitExt(path) {
  const slash = path.lastIndexOf("/");
  const dot = path.lastIndexOf(".");
  if (dot > slash + 1) {
    return { stem: path.slice(0, dot), ext: path.slice(dot) };
  }
  return { stem: path, ext: "" };
}
