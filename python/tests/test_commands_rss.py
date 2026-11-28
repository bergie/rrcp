import unittest

from rrcp.commands.rss import (
    FetchError,
    check_url_scheme,
    default_fetch,
    note_markdown,
    parse_feed,
    slugify,
    strip_html,
)

RSS_SAMPLE = """<?xml version="1.0"?>
<rss version="2.0"><channel>
<title>Harbour Log</title>
<item>
  <title>Engine hours logged</title>
  <link>https://example.org/log/1</link>
  <guid>urn:log:1</guid>
  <pubDate>Thu, 26 Nov 2026 08:00:00 GMT</pubDate>
  <description>&lt;p&gt;Ran the &lt;b&gt;engine&lt;/b&gt; for 3 hours.&lt;/p&gt;</description>
</item>
<item>
  <title>Second entry</title>
  <link>https://example.org/log/2</link>
  <guid>urn:log:2</guid>
</item>
</channel></rss>
"""

ATOM_SAMPLE = """<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<title>Atom feed</title>
<entry>
  <title>Käyttöä</title>
  <link href="https://example.org/a/1"/>
  <id>urn:a:1</id>
  <updated>2026-11-26T08:00:00Z</updated>
  <summary>Suomea <b>tekstiä</b>.</summary>
</entry>
</feed>
"""


class ParseFeedTests(unittest.TestCase):
    def test_rss_entries(self):
        entries = parse_feed(RSS_SAMPLE.encode(), fetched_at=1795679520.0)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["title"], "Engine hours logged")
        self.assertEqual(entries[0]["link"], "https://example.org/log/1")
        self.assertEqual(entries[0]["guid"], "urn:log:1")
        self.assertEqual(entries[0]["date"], "2026-11-26")  # RFC 2822 normalized

    def test_atom_entries(self):
        entries = parse_feed(ATOM_SAMPLE.encode(), fetched_at=1795679520.0)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["title"], "Käyttöä")
        self.assertEqual(entries[0]["link"], "https://example.org/a/1")
        self.assertEqual(entries[0]["guid"], "urn:a:1")

    def test_malformed_xml_rejected(self):
        with self.assertRaises(FetchError):
            parse_feed(b"not xml at all")

    def test_empty_feed_rejected(self):
        with self.assertRaises(FetchError):
            parse_feed(b"<?xml version='1.0'?><rss version='2.0'><channel/></rss>")


class NoteRenderingTests(unittest.TestCase):
    def test_markdown_note_has_title_link_and_stripped_text(self):
        entry = parse_feed(RSS_SAMPLE.encode())[0]
        note = note_markdown(entry, "https://example.org/log.xml").decode()
        self.assertIn("# Engine hours logged", note)
        self.assertIn("- Link: https://example.org/log/1", note)
        self.assertIn("Ran the engine for 3 hours.", note)
        self.assertNotIn("<b>", note)

    def test_strip_html(self):
        self.assertEqual(strip_html("<p>A &amp; B</p>"), "A & B")
        self.assertEqual(strip_html(""), "")

    def test_slugify(self):
        self.assertEqual(slugify("My Boat's Log!"), "my-boat-s-log")
        self.assertEqual(slugify("   "), "item")
        # non-ascii runs collapse to dashes, keeping the ascii fragments
        self.assertEqual(slugify("Käyttöä"), "k-ytt")

    def test_dtd_feeds_rejected(self):
        # RSS/Atom never need a DTD; refusing them closes xml.etree's
        # entity-expansion ("billion laughs") exposure on the gateway
        bomber = (
            b"<?xml version='1.0'?>\n<!DOCTYPE lolz [\n<!ENTITY lol 'lol'>\n"
            b"]>\n<rss>&lol;</rss>"
        )
        with self.assertRaises(FetchError):
            parse_feed(bomber)

    def test_url_scheme_allowlist(self):
        # only plain HTTP(S) feeds are fetchable: the url arg is chosen by
        # the requester and the gateway is internet-facing, so file://
        # (local file read) and other schemes are refused before any I/O
        self.assertIsNone(check_url_scheme("https://example.org/feed.xml"))
        self.assertIsNone(check_url_scheme("HTTP://example.org/feed.xml"))
        for url in (
            "file:///etc/passwd",
            "ftp://example.org/feed.xml",
            "gopher://example.org/",
            "example.org/feed.xml",
        ):
            with self.assertRaises(FetchError):
                check_url_scheme(url)
        # the production fetcher enforces the same rule before touching
        # the network, so no local file is ever opened
        with self.assertRaises(FetchError):
            default_fetch("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
