"""``rss-fetch`` — have an internet-connected gateway node fetch feeds.

The gateway answers a ``rss-fetch`` job with a ``sync-delta`` reply whose
payload carries the new entries as Markdown notes, addressed to the
requesting node. The requester's ordinary ``sync-delta`` handler writes
them into its share, where the regular folder-sync machinery versions and
propagates them — fetching and syncing reuse one pipeline.

Job args (space-separated ``key=value``, per §3.1):

* ``url`` — the feed URL (required; URLs carry no raw spaces)
* ``max_items`` — cap on entries per fetch (default 20)
* ``feed`` — directory name under ``rss/`` (default: derived from the URL host)

Note layout: ``rss/<feed>/<yyyymmdd>-<slug>-<guidhash8>.md`` — the GUID
hash makes paths content-stable, so an entry is fetched once and repeated
fetches deduplicate through the gateway's per-URL seen-state (persisted
under the spool ``state/`` directory).

Parsing is standard-library only (RSS 2.0 and Atom via ``xml.etree``).
The fetch function is injectable for tests; production uses ``urllib``
with a short timeout. Descriptions are crudely tag-stripped into plain
text — good enough for reading notes, not a HTML rendering engine.
"""

import hashlib
import html
import json
import os
import re
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from ..auth import RELATION_WRITE
from ..sync.delta import DeltaWriter

ATOM_NS = "{http://www.w3.org/2005/Atom}"

DEFAULT_MAX_ITEMS = 20
FETCH_TIMEOUT_SECONDS = 20
USER_AGENT = "rrcp-gateway/0.1 (+https://github.com/bergie/rrcp)"
SEEN_STATE_LIMIT = 500

#: Only web feeds are fetched. The gateway is internet-facing and the
#: ``url`` arg is chosen by the requester, so ``file://`` (local file
#: read), ``ftp://``, and everything else is refused; redirects that
#: leave HTTP(S) are refused too.
ALLOWED_SCHEMES = frozenset(("http", "https"))


class FetchError(RuntimeError):
    """A feed could not be fetched or parsed."""


def check_url_scheme(url):
    """Raise :class:`FetchError` unless *url* is a plain HTTP(S) URL."""
    scheme = urllib.request.urlsplit(url).scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise FetchError(f"unsupported URL scheme: {scheme or '(none)'}")


def _local(tag):
    """Local name of an XML tag, namespace-stripped."""
    return tag.rsplit("}", 1)[-1]


def _text_of(element):
    return (element.text or "").strip() if element is not None else ""


def _entry_link(element):
    for child in element:
        name = _local(child.tag)
        if name == "link":
            href = child.get("href")
            if href:
                return href.strip()
            if (child.text or "").strip():
                return child.text.strip()
    return ""


def _entry_id(element):
    for child in element:
        if _local(child.tag) in ("guid", "id"):
            value = _text_of(child)
            if value:
                return value
    # fall back to the link, then the title — anything stable per entry
    return _entry_link(element) or _text_of(next((c for c in element if _local(c.tag) == "title"), None))


def _entry_summary(element):
    for child in element:
        if _local(child.tag) in ("description", "summary", "content"):
            value = _text_of(child)
            if value:
                return value
    return ""


def _entry_date(element, fetched_at):
    for child in element:
        if _local(child.tag) in ("pubDate", "published", "updated", "date"):
            raw = _text_of(child)
            if raw:
                return _normalize_date(raw)
    return time.strftime("%Y-%m-%d", time.gmtime(fetched_at))


def _normalize_date(raw):
    """RFC 2822 / ISO-8601 feed dates to ``YYYY-MM-DD``; raw otherwise."""
    try:
        from email.utils import parsedate_to_datetime

        return parsedate_to_datetime(raw).date().isoformat()
    except (TypeError, ValueError):
        try:
            return time.strftime("%Y-%m-%d", time.strptime(raw[:10], "%Y-%m-%d"))
        except ValueError:
            return raw


def parse_feed(data, fetched_at=None):
    """Parse RSS 2.0 or Atom XML into entry dicts (title, link, id, ...)."""
    fetched_at = fetched_at if fetched_at is not None else time.time()
    # RSS/Atom feeds never need a DTD; refusing documents with one also
    # closes xml.etree's entity-expansion ("billion laughs") exposure on
    # expat builds that predate the built-in amplification limits
    if b"<!doctype" in data.lower():
        raise FetchError("feed DTDs are not accepted")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise FetchError(f"malformed feed XML: {exc}") from exc
    entries = []
    for element in root.iter():
        name = _local(element.tag)
        if name in ("item", "entry"):
            title = ""
            for child in element:
                if _local(child.tag) == "title":
                    title = _text_of(child)
                    break
            entries.append(
                {
                    "title": title or "(untitled)",
                    "link": _entry_link(element),
                    "guid": _entry_id(element) or title,
                    "summary": _entry_summary(element),
                    "date": _entry_date(element, fetched_at),
                }
            )
    if not entries:
        raise FetchError("feed contains no entries")
    return entries


def default_fetch(url, timeout=FETCH_TIMEOUT_SECONDS):
    """Fetch *url* over HTTP(S) and return the response body bytes.

    The scheme is checked before any I/O and again on the final URL, so
    ``file://`` requests and out-of-scheme redirects are both refused.
    """
    check_url_scheme(url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            check_url_scheme(response.geturl())
            return response.read()
    except (OSError, ValueError) as exc:
        raise FetchError(f"fetch failed for {url}: {exc}") from exc


def slugify(text, fallback="item"):
    """Filesystem-safe lowercase slug of *text*."""
    text = re.sub(r"<[^>]+>", "", text or "")
    text = html.unescape(text).lower()
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text[:48] or fallback


def strip_html(text):
    """Crudely reduce an HTML description to plain text."""
    if not text:
        return ""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return html.unescape(re.sub(r"\s+", " ", text)).strip()


def note_markdown(entry, feed_url):
    """Render one entry as an Obsidian-friendly Markdown note."""
    lines = [f"# {strip_html(entry['title']) or '(untitled)'}", ""]
    if entry["link"]:
        lines += [f"- Link: {entry['link']}"]
    lines += [f"- Published: {entry['date']}", f"- Feed: {feed_url}", ""]
    summary = strip_html(entry["summary"])
    if summary:
        lines += [summary, ""]
    return "\n".join(lines).encode("utf-8")


def feed_dir_name(args, url):
    name = args.get("feed") or slugify(urllib.request.urlsplit(url).netloc, "feed")
    return slugify(name, "feed")


class _State:
    """Per-URL seen-GUID state, persisted as JSON."""

    def __init__(self, path):
        self.path = path
        self._data = {"seen": []}
        if os.path.exists(path):
            with open(path) as handle:
                self._data = json.load(handle)

    def seen(self, guid):
        return guid in self._data["seen"]

    def mark(self, guid):
        seen = self._data["seen"]
        seen.append(guid)
        self._data["seen"] = seen[-SEEN_STATE_LIMIT:]

    def save(self):
        # concurrent rss-fetch jobs for the same URL share this State; a
        # shared ``.tmp`` staging path would race the rename (ENOENT), so
        # stage under a unique name and serialize saves per instance
        staging = f"{self.path}.{uuid.uuid4().hex}.tmp"
        with open(staging, "w") as handle:
            json.dump(self._data, handle)
        os.replace(staging, self.path)


def make_rss_fetch_handler(
    spool, authority, identity_hash, *, node_name, state_dir, fetch=default_fetch, now=None
):
    """Build the ``rss-fetch`` handler wired to reply-job enqueueing.

    *node_name* is the gateway's ``--node`` name (origin of the version
    vectors on generated notes). *state_dir* persists per-URL seen-GUID
    state (usually the spool ``state/`` directory). *fetch* is injectable
    for tests. The handler replies with a ``sync-delta`` write grant on
    the target share, minted the same way the daemon mints its own.
    """

    def _time():
        if now is None:
            return int(time.time())
        if callable(now):
            return int(now())
        return int(now)

    def rss_fetch(envelope, args, context=None):
        url = args.get("url")
        if not url:
            raise FetchError("missing url arg")
        check_url_scheme(url)
        max_items = int(args.get("max_items", DEFAULT_MAX_ITEMS))
        feed_dir = feed_dir_name(args, url)

        state = _State(os.path.join(state_dir, f"rss-{hashlib.sha256(url.encode()).hexdigest()[:16]}.json"))
        fetched_at = float(_time())
        entries = [
            entry for entry in parse_feed(fetch(url), fetched_at) if not state.seen(entry["guid"])
        ][:max_items]
        writer = DeltaWriter()
        share = args.get("share", "notes")
        for entry in entries:
            guid_hash = hashlib.sha256(entry["guid"].encode("utf-8")).hexdigest()[:8]
            path = (
                f"rss/{feed_dir}/{entry['date'].replace('-', '')[:8]}"
                f"-{slugify(entry['title'])}-{guid_hash}.md"
            )
            writer.add_file(path, note_markdown(entry, url), mtime=fetched_at, ver={node_name: 1})
            state.mark(entry["guid"])
        if entries:
            state.save()
            _enqueue_delta_reply(envelope, writer.getvalue(), share, context)

    def _enqueue_delta_reply(envelope, payload, share, context=None):
        from ..cli import _enqueue_delta

        destination = (
            context.get("sender_destination_hash")
            if context and context.get("sender_destination_hash")
            else bytes.fromhex(envelope.fields["src"])
        )
        _enqueue_delta(spool, authority, identity_hash, destination, share, payload)

    return rss_fetch
