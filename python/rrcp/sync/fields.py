"""Field token encoding for share index lines and delta headers.

Both the §6.1 index lines (``path=... sha256=...``) and the §6.2 delta
headers (``#! rncp-file <len> path=...``) are space-delimited
``key=value`` token streams. Real-world note vaults have spaces and
non-ASCII characters in filenames, so values containing spaces or
quotes are double-quoted with backslash escapes (``\\`` → ``\\\\``,
``"`` → ``\\"``), and header lines are UTF-8 encoded. Parsers accept
both quoted and unquoted tokens, so simple paths keep their historical
wire form.

Share *names* (envelope ``args``) stay space-free slugs — they are Dacar
object labels, not file paths.
"""

_HEADER_RE = None  # no regex needed; tokenizer is hand-rolled


def quote_value(value):
    """Return *value* as a token value, quoted and escaped when needed."""
    value = str(value)
    if value == "":
        return '""'
    if " " in value or '"' in value or "\\" in value:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def tokenize(line):
    """Split a header line into ``(key, value)`` pairs, honoring quotes."""
    pairs = []
    i = 0
    length = len(line)
    while i < length:
        while i < length and line[i] == " ":
            i += 1
        if i >= length:
            break
        eq = line.find("=", i)
        if eq == -1:
            raise ValueError(f"malformed token (no '='): {line[i:]!r}")
        key = line[i:eq]
        if not key or " " in key:
            raise ValueError(f"malformed token key: {key!r}")
        i = eq + 1
        if i < length and line[i] == '"':
            i += 1
            chars = []
            while True:
                if i >= length:
                    raise ValueError(f"unterminated quoted value: {line!r}")
                ch = line[i]
                if ch == "\\" and i + 1 < length:
                    chars.append(line[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                chars.append(ch)
                i += 1
            value = "".join(chars)
        else:
            end = line.find(" ", i)
            if end == -1:
                value, i = line[i:], length
            else:
                value, i = line[i:end], end
        pairs.append((key, value))
    return pairs


def format_fields(pairs):
    """Serialize ``(key, value)`` pairs into a header line body."""
    return " ".join(f"{key}={quote_value(value)}" for key, value in pairs)
