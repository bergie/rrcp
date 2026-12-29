/*
 * RRCP C++ port — content-sync receiver (profiles/content-sync.md §4.1).
 * Mirrors the canonical python/tests/test_content_sync.py: the batch
 * parser (framing, sha256, refs), the ContentStore class semantics
 * (replace/ttl/append/rev rules, invalid-vs-stale), the §5
 * authorization mapping, and the authorized dispatch path through
 * buildHandlers.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

#include "Rrcp/Content.h"
#include "Rrcp/Handlers.h"
#include "Rrcp/Sha256.h"

#include <map>

namespace {

	Rrcp::PosixFs fs;
	std::unique_ptr<RrcpTest::TempDir> tmp;

	Rrcp::Bytes SALT;
	Rrcp::Bytes ownerKey() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001020304050607", out
		);
		return out;
	}
	Rrcp::Bytes ownerHashBytes() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes("abd754a99553f44dd1d8c5dff43b00a4", out);
		return out;
	}
	Rrcp::Bytes ownerPubBytes() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"de8f149f39bde3c99971dc6141dda6afc1a185de14af7c52f702ff5aaaf51ae8", out
		);
		return out;
	}

	Rrcp::Bytes peerBytes(int seed = 3) {
		Rrcp::Bytes peer;
		for (int i = 0; i < 16; i++) {
			peer.push_back((uint8_t)(seed + i));
		}
		return peer;
	}

	Rrcp::Bytes bytesOf(const std::string& text) {
		return Rrcp::Bytes(text.begin(), text.end());
	}

	std::string textOf(const Rrcp::Bytes& data) {
		return std::string(data.begin(), data.end());
	}

	// One "#!"-framed block with a correct payload sha256 header field;
	// extra header fields append after the sha256.
	Rrcp::Bytes block(
		const std::string& kind,
		const Rrcp::Bytes& payload,
		const std::map<std::string, std::string>& fields = {}
	) {
		std::string header = "#! " + kind + " " + std::to_string(payload.size());
		header += " sha256=" + Rrcp::bytesToHex(Rrcp::sha256(payload));
		for (const auto& field : fields) {
			header += " " + field.first + "=" + field.second;
		}
		header += "\n";
		Rrcp::Bytes out = bytesOf(header);
		out.insert(out.end(), payload.begin(), payload.end());
		return out;
	}

	Rrcp::Bytes slotNdb(const std::string& name, int rev) {
		return bytesOf("slot=" + name + "\nrev=" + std::to_string(rev) + "\n");
	}

	// One wired node: spool + content store + dispatcher with the same
	// buildHandlers factory the Node uses.
	struct Fixture {
		std::unique_ptr<RrcpTest::TempDir> tmp;
		std::unique_ptr<Rrcp::Spool> spool;
		std::unique_ptr<Rrcp::ShareAuthority> authority;
		std::unique_ptr<Rrcp::SharePolicy> policy;
		std::unique_ptr<Rrcp::ContentStore> contentStore;
		std::map<std::string, Rrcp::Handler> handlers;
		std::unique_ptr<Rrcp::Dispatcher> dispatcher;
		Rrcp::PosixFs fs;

		Fixture() {
			tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
			spool = std::unique_ptr<Rrcp::Spool>(
				new Rrcp::Spool(&fs, Rrcp::joinPath(tmp->path(), "spool"))
			);
			authority = std::unique_ptr<Rrcp::ShareAuthority>(
				new Rrcp::ShareAuthority("feeds", ownerKey(), ownerHashBytes(), SALT)
			);
			policy = std::unique_ptr<Rrcp::SharePolicy>(
				new Rrcp::SharePolicy(ownerHashBytes(), SALT, ownerPubBytes())
			);
			contentStore = std::unique_ptr<Rrcp::ContentStore>(
				new Rrcp::ContentStore(&fs, Rrcp::joinPath(tmp->path(), "content"), 1795679000)
			);
			handlers = Rrcp::buildHandlers({}, *spool, textOf(peerBytes()), 604800, 1795679000, contentStore.get());
			dispatcher = std::unique_ptr<Rrcp::Dispatcher>(
				new Rrcp::Dispatcher(spool.get(), policy.get(), handlers, 1795679000)
			);
		}

		Rrcp::Bytes peer() const { return peerBytes(); }

		std::vector<Rrcp::Receipt> dispatch() {
			return dispatcher->processRx("-", 1795679000, peer());
		}

		std::string contentPath(const std::string& relative) const {
			return Rrcp::joinPath(contentStore->root(), relative);
		}
	};

	Fixture* fixture = nullptr;

	bool pathExists(const std::string& path) {
		return fs.exists(path);
	}

	std::string readFileText(const std::string& path) {
		return textOf(fs.readFile(path));
	}

}

void setUp(void) {
	SALT.clear();
	(void)Rrcp::hexToBytes(
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", SALT
	);
}

void tearDown(void) {}

// -- parser -------------------------------------------------------------------

void test_parse_batch_parses_blocks_and_refs(void) {
	Rrcp::Bytes slot = slotNdb("weather", 41);
	Rrcp::Bytes body = bytesOf("# Article\n\nbody text\n");
	Rrcp::Bytes payload = block("slot", slot, { { "name", "weather" }, { "rev", "41" } });
	Rrcp::Bytes article = block("article", body, { { "url_hash", "1a2b3c4d5e6f7a8b" }, { "rev", "3" } });
	payload.insert(payload.end(), article.begin(), article.end());
	Rrcp::Bytes refs = bytesOf("refs=feed-x:1a2b3c4d5e6f7a8b feed-y:0badc0de00000000\n");
	payload.insert(payload.end(), refs.begin(), refs.end());

	Rrcp::Batch batch = Rrcp::parseBatch(payload);
	TEST_ASSERT_EQUAL_UINT32(2, batch.blocks.size());
	TEST_ASSERT_EQUAL_STRING("slot", batch.blocks[0].kind.c_str());
	TEST_ASSERT_EQUAL_STRING("weather", batch.blocks[0].fields.at("name").c_str());
	TEST_ASSERT_EQUAL_UINT32(slot.size(), batch.blocks[0].payload.size());
	TEST_ASSERT_EQUAL_MEMORY(slot.data(), batch.blocks[0].payload.data(), slot.size());
	TEST_ASSERT_EQUAL_STRING("article", batch.blocks[1].kind.c_str());
	TEST_ASSERT_EQUAL_UINT32(2, batch.refs.size());
	TEST_ASSERT_EQUAL_STRING("feed-x", batch.refs[0].first.c_str());
	TEST_ASSERT_EQUAL_STRING("1a2b3c4d5e6f7a8b", batch.refs[0].second.c_str());
	TEST_ASSERT_EQUAL_STRING("0badc0de00000000", batch.refs[1].second.c_str());
}

void test_parse_batch_rejects_sha256_mismatch(void) {
	std::map<std::string, std::string> fields = { { "name", "x" }, { "rev", "1" } };
	Rrcp::Bytes payload = block("slot", bytesOf("AAAAA"), fields);
	// corrupt the declared hash
	std::string text = textOf(payload);
	size_t sha = text.find("sha256=");
	text.replace(sha + 7, 64, std::string(64, '0'));
	TEST_ASSERT_THROW_RRCP(Rrcp::parseBatch(bytesOf(text)));
}

void test_parse_batch_rejects_truncated_block(void) {
	std::string header =
		"#! slot 100 name=x rev=1 sha256=" + std::string(64, 'a') + "\n";
	Rrcp::Bytes payload = bytesOf(header + "short");
	TEST_ASSERT_THROW_RRCP(Rrcp::parseBatch(payload));
}

void test_parse_batch_rejects_unparseable_line(void) {
	TEST_ASSERT_THROW_RRCP(Rrcp::parseBatch(bytesOf("hello world\n")));
}

// -- store --------------------------------------------------------------------

void test_slot_replace_semantics(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	std::map<std::string, std::string> fields = { { "name", "weather" } };
	Rrcp::Bytes v1 = slotNdb("weather", 1);
	(void)store.applyBatch(block("slot", v1, { { "name", "weather" }, { "rev", "1" } }));
	Rrcp::Bytes v3 = slotNdb("weather", 3);
	Rrcp::ContentStore::Stats stats =
		store.applyBatch(block("slot", v3, { { "name", "weather" }, { "rev", "3" } }));
	TEST_ASSERT_EQUAL_INT(1, stats.slots);
	TEST_ASSERT_EQUAL_STRING(
		"slot=weather\nrev=3\n", readFileText(Rrcp::joinPath(tmp->path(), "slots/weather.ndb")).c_str()
	);
}

void test_slot_older_rev_is_stale(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	(void)store.applyBatch(block("slot", slotNdb("weather", 3), { { "name", "weather" }, { "rev", "3" } }));
	Rrcp::ContentStore::Stats stats =
		store.applyBatch(block("slot", slotNdb("weather", 1), { { "name", "weather" }, { "rev", "1" } }));
	TEST_ASSERT_EQUAL_INT(1, stats.stale);
	TEST_ASSERT_EQUAL_STRING(
		"slot=weather\nrev=3\n", readFileText(Rrcp::joinPath(tmp->path(), "slots/weather.ndb")).c_str()
	);
}

void test_item_cursor_dedup(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	Rrcp::Bytes row = bytesOf("guid_hash=9f01 url_hash=1a2b3c4d5e6f7a8b title=Hi\n");
	std::map<std::string, std::string> fields = {
		{ "slot", "feed-x" }, { "cursor", "1042" }, { "guid_hash", "9f01" },
		{ "url_hash", "1a2b3c4d5e6f7a8b" },
	};
	Rrcp::Bytes first = block("item", row, fields);
	(void)store.applyBatch(first);
	// the same cursor again: stale
	Rrcp::ContentStore::Stats stats = store.applyBatch(first);
	TEST_ASSERT_EQUAL_INT(1, stats.stale);
	// a newer cursor: applied
	fields["cursor"] = "1043";
	stats = store.applyBatch(block("item", row, fields));
	TEST_ASSERT_EQUAL_INT(1, stats.items);
	TEST_ASSERT_TRUE(pathExists(Rrcp::joinPath(tmp->path(), "items/feed-x/1042.ndb")));
	TEST_ASSERT_TRUE(pathExists(Rrcp::joinPath(tmp->path(), "items/feed-x/1043.ndb")));
}

void test_article_rev_semantics(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	Rrcp::Bytes body1 = bytesOf("# v1\n");
	Rrcp::Bytes body2 = bytesOf("# v2\n");
	(void)store.applyBatch(block("article", body1, { { "url_hash", "1a2b3c4d5e6f7a8b" }, { "rev", "1" } }));
	Rrcp::ContentStore::Stats stats = store.applyBatch(
		block("article", body1, { { "url_hash", "1a2b3c4d5e6f7a8b" }, { "rev", "1" } })
	);
	TEST_ASSERT_EQUAL_INT(1, stats.stale);
	(void)store.applyBatch(block("article", body2, { { "url_hash", "1a2b3c4d5e6f7a8b" }, { "rev", "2" } }));
	TEST_ASSERT_EQUAL_MEMORY(
		body2.data(),
		fs.readFile(Rrcp::joinPath(tmp->path(), "web/1a2b3c4d5e6f7a8b/body.md")).data(),
		body2.size()
	);
	std::string meta = readFileText(Rrcp::joinPath(tmp->path(), "web/1a2b3c4d5e6f7a8b/meta.ndb"));
	TEST_ASSERT_NOT_NULL(strstr(meta.c_str(), "rev=2"));
}

void test_bad_url_hash_counted_invalid(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	Rrcp::ContentStore::Stats stats = store.applyBatch(
		block("article", bytesOf("# x\n"), { { "url_hash", "ZZZZ" }, { "rev", "1" } })
	);
	TEST_ASSERT_EQUAL_INT(1, stats.invalid);
	TEST_ASSERT_FALSE(pathExists(Rrcp::joinPath(tmp->path(), "web")));
}

void test_malformed_record_counted_invalid_not_stale(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	// missing rev: a validation failure, not an older revision; dropped
	// alone per the Dacar §11.2.4 batch precedent
	Rrcp::ContentStore::Stats stats =
		store.applyBatch(block("slot", bytesOf("nonsense"), { { "name", "weather" } }));
	TEST_ASSERT_EQUAL_INT(1, stats.invalid);
	TEST_ASSERT_EQUAL_INT(0, stats.stale);
	TEST_ASSERT_FALSE(pathExists(Rrcp::joinPath(tmp->path(), "slots/weather.ndb")));
}

void test_refs_recorded(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	Rrcp::ContentStore store(&fs, tmp->path(), 1795679000);
	Rrcp::Bytes payload = block(
		"article", bytesOf("# x\n"), { { "url_hash", "1a2b3c4d5e6f7a8b" }, { "rev", "1" } }
	);
	Rrcp::Bytes refs = bytesOf("refs=feed-x:1a2b3c4d5e6f7a8b\n");
	payload.insert(payload.end(), refs.begin(), refs.end());
	(void)store.applyBatch(payload);
	TEST_ASSERT_EQUAL_STRING(
		"feed-x\t1a2b3c4d5e6f7a8b\n",
		readFileText(Rrcp::joinPath(tmp->path(), "state/refs.tsv")).c_str()
	);
}

// -- authorization mapping ------------------------------------------------------

void test_content_collection_derivation(void) {
	// precedence: explicit collection= arg, then the slot naming
	// convention, then the content-fetch kind mapping, else feeds
	std::map<std::string, std::string> args = { { "slot", "feed-x" }, { "collection", "weather" } };
	TEST_ASSERT_EQUAL_STRING("weather", Rrcp::contentCollection(args).c_str());
	args = { { "slot", "feed-x" } };
	TEST_ASSERT_EQUAL_STRING("feeds", Rrcp::contentCollection(args).c_str());
	args = { { "slot", "weather" } };
	TEST_ASSERT_EQUAL_STRING("weather", Rrcp::contentCollection(args).c_str());
	args = { { "slot", "tides-morning" } };
	TEST_ASSERT_EQUAL_STRING("weather", Rrcp::contentCollection(args).c_str());
	args = { { "kind", "article" } };
	TEST_ASSERT_EQUAL_STRING("feeds", Rrcp::contentCollection(args).c_str());
	args = { { "kind", "image" } };
	TEST_ASSERT_EQUAL_STRING("feeds", Rrcp::contentCollection(args).c_str());
	args = { { "kind", "book" } };
	TEST_ASSERT_EQUAL_STRING("books", Rrcp::contentCollection(args).c_str());
	args = { { "kind", "book" }, { "collection", "ebooks" } };
	TEST_ASSERT_EQUAL_STRING("ebooks", Rrcp::contentCollection(args).c_str());
	std::map<std::string, std::string> empty;
	TEST_ASSERT_EQUAL_STRING("feeds", Rrcp::contentCollection(empty).c_str());
}

void test_authorization_target_mapping(void) {
	Rrcp::AuthTarget target;
	std::map<std::string, std::string> args = { { "slot", "feed-x" } };
	TEST_ASSERT_EQUAL(
		Rrcp::AuthRequirement::Required,
		Rrcp::authorizationTarget("content-sync", args, target)
	);
	TEST_ASSERT_EQUAL_STRING("rrcp:content:feeds", target.objectId.c_str());
	TEST_ASSERT_EQUAL_STRING("write", target.relation.c_str());
	args["slot"] = "weather";
	(void)Rrcp::authorizationTarget("content-sync", args, target);
	TEST_ASSERT_EQUAL_STRING("rrcp:content:weather", target.objectId.c_str());
	(void)Rrcp::authorizationTarget("content-pull", args, target);
	TEST_ASSERT_EQUAL_STRING("rrcp:content:weather", target.objectId.c_str());
	TEST_ASSERT_EQUAL_STRING("read", target.relation.c_str());
	args = { { "url", "https://example.com/x" }, { "kind", "book" } };
	(void)Rrcp::authorizationTarget("content-fetch", args, target);
	TEST_ASSERT_EQUAL_STRING("rrcp:content:books", target.objectId.c_str());
	TEST_ASSERT_EQUAL_STRING("execute", target.relation.c_str());
}

// -- content-fetch (§4.3) -------------------------------------------------------

void test_ssrf_guard_refused_and_allowed(void) {
	// each case resolves to its own addresses (the Python test's shape):
	// the guard refuses on the RESOLVED address, not the URL text
	Rrcp::ssrfCheckUrl("https://example.com/marine/yanmar-cooling",
		[](const std::string&) { return std::vector<std::string>{ "93.184.216.34" }; });
	// allowed scheme: gemini rides the §6 allowlist too
	Rrcp::ssrfCheckUrl("gemini://example.org/notes.gmi",
		[](const std::string&) { return std::vector<std::string>{ "93.184.216.34" }; });

	const std::vector<std::pair<std::string, std::vector<std::string>>> refused = {
		{ "http://127.0.0.1/x", { "127.0.0.1" } },
		{ "http://169.254.169.254/meta", { "169.254.169.254" } },  // cloud metadata
		{ "http://10.0.0.1/x", { "10.0.0.1" } },
		{ "http://192.168.2.140/x", { "192.168.2.140" } },
		{ "http://[::1]/x", { "::1" } },
		{ "http://[fc00::1]/x", { "fc00::1" } },
		{ "http://[::ffff:127.0.0.1]/x", { "::ffff:127.0.0.1" } },  // v4-mapped
		{ "ftp://example.com/x", { "93.184.216.34" } },
		{ "http://user:pw@example.com/x", { "93.184.216.34" } },  // credentials
	};
	for (const auto& entry : refused) {
		try {
			const std::vector<std::string> resolved = entry.second;
			Rrcp::ssrfCheckUrl(entry.first,
				[resolved](const std::string&) { return resolved; });
			TEST_FAIL_MESSAGE(entry.first.c_str());
		} catch (const Rrcp::Error& error) {
			TEST_ASSERT_NOT_NULL(strstr(error.what(), "url-unsafe:"));
		}
	}
	TEST_ASSERT_THROW_RRCP(Rrcp::ssrfCheckUrl("not-a-url",
		[](const std::string&) { return std::vector<std::string>{}; }));
}

void test_refused_address_classification(void) {
	const std::vector<std::string> refused = {
		"127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.0.2", "169.254.169.254",
		"224.0.0.1", "240.0.0.1", "255.255.255.255", "0.0.0.0",
		"::1", "::", "fe80::1", "fc00::1", "fd00::5", "ff02::1", "::ffff:10.0.0.1",
	};
	for (const auto& address : refused) {
		TEST_ASSERT_TRUE_MESSAGE(Rrcp::refusedAddress(address), address.c_str());
	}
	const std::vector<std::string> allowed = { "93.184.216.34", "8.8.8.8", "2606:4700::1111", "2001:db8::10" };
	for (const auto& address : allowed) {
		TEST_ASSERT_FALSE_MESSAGE(Rrcp::refusedAddress(address), address.c_str());
	}
}

void test_dotted_quad_parse_is_strict(void) {
	int octets[4] = { 0, 0, 0, 0 };
	// the refused set must parse, and parse to the written values
	TEST_ASSERT_TRUE(Rrcp::parseDottedQuad("127.0.0.1", octets));
	TEST_ASSERT_EQUAL_INT(127, octets[0]);
	TEST_ASSERT_TRUE(Rrcp::parseDottedQuad("169.254.169.254", octets));
	TEST_ASSERT_EQUAL_INT(169, octets[0]);
	TEST_ASSERT_EQUAL_INT(254, octets[3]);
	// malformed forms must not parse: the address then falls through to
	// the IPv6 classification instead of trusting a partial read
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("999.1.1.1", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("10.0.0", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("10.0.0.1.5", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("10.0.0.", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("a.0.0.1", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("", octets));
	TEST_ASSERT_FALSE(Rrcp::parseDottedQuad("10.0.0.1 ", octets));
}

void test_fetch_job_file_format_and_sequence(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	const std::string inbox = Rrcp::joinPath(tmp->path(), "out/fetch");
	const std::string path = Rrcp::writeFetchJob(&fs, inbox, "https://example.com/a", "article");
	std::string name = path.substr(path.rfind('/') + 1);
	TEST_ASSERT_EQUAL_UINT32(12, name.size());
	TEST_ASSERT_EQUAL_STRING(".msg", name.substr(8).c_str());
	const std::string content = readFileText(path);
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "schema: reader/fetch\n"));
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "url: https://example.com/a\n"));
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "kind: article\n"));
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "--end--"));
	// the sequence increments
	const std::string second = Rrcp::writeFetchJob(&fs, inbox, "https://example.com/b", "book");
	TEST_ASSERT_TRUE(second.substr(second.rfind('/') + 1).rfind("00000002", 0) == 0);
}

void test_fetch_job_sequence_continues_from_existing(void) {
	tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
	const std::string inbox = Rrcp::joinPath(tmp->path(), "out/fetch");
	fs.mkdirs(inbox);
	fs.writeFile(Rrcp::joinPath(inbox, "00000041.msg"), bytesOf("schema: reader/fetch\n"));
	const std::string path = Rrcp::writeFetchJob(&fs, inbox, "https://example.com/new", "article");
	TEST_ASSERT_TRUE(path.substr(path.rfind('/') + 1).rfind("00000042", 0) == 0);
}

void test_dispatch_content_fetch_with_execute_cap_writes_job(void) {
	fixture = new Fixture();
	// the fixture builds its handlers WITHOUT a fetch inbox — a fetch
	// inbox is a gateway-only wiring; build a second dispatcher with one
	const std::string inbox = Rrcp::joinPath(fixture->tmp->path(), "gateway-inbox");
	std::map<std::string, Rrcp::Handler> handlers = Rrcp::buildHandlers(
		{}, *fixture->spool, textOf(peerBytes()), 604800, 1795679000,
		fixture->contentStore.get(), inbox
	);
	Rrcp::Dispatcher dispatcher(fixture->spool.get(), fixture->policy.get(), handlers, 1795679000);
	std::map<std::string, std::string> fields;
	fields["v"] = "1";
	fields["id"] = "cafebeef";
	fields["grade"] = "A";
	fields["src"] = Rrcp::bytesToHex(fixture->peer());
	fields["dst"] = Rrcp::bytesToHex(fixture->peer());
	fields["created"] = "1795679000";
	fields["ttl"] = "86400";
	fields["cmd"] = "content-fetch";
	fields["args"] = "url=https://bergie.iki.fi/blog/some-post/ kind=article";
	fields["cap"] = fixture->authority->mintGrant("rrcp:content:feeds", Rrcp::RELATION_EXECUTE, fixture->peer());
	Rrcp::Envelope envelope(fields, Rrcp::Bytes());
	(void)fixture->spool->receive(envelope.serialize());
	std::vector<Rrcp::Receipt> receipts = dispatcher.processRx("-", 1795679000, fixture->peer());
	TEST_ASSERT_EQUAL_UINT32(1, receipts.size());
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_UINT32(1, fs.listDir(inbox).size());
	const std::string content = readFileText(Rrcp::joinPath(inbox, fs.listDir(inbox)[0]));
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "url: https://bergie.iki.fi/blog/some-post/"));
	TEST_ASSERT_NOT_NULL(strstr(content.c_str(), "kind: article"));
	delete fixture;
	fixture = nullptr;
}

void test_dispatch_content_fetch_url_unsafe_rejected(void) {
	fixture = new Fixture();
	// the fixture builds its handlers WITHOUT a fetch inbox — a fetch
	// inbox is a gateway-only wiring; build a second dispatcher with one
	std::map<std::string, Rrcp::Handler> handlers = Rrcp::buildHandlers(
		{}, *fixture->spool, textOf(peerBytes()), 604800, 1795679000,
		fixture->contentStore.get(),
		Rrcp::joinPath(fixture->tmp->path(), "gateway-inbox")
	);
	Rrcp::Dispatcher dispatcher(fixture->spool.get(), fixture->policy.get(), handlers, 1795679000);
	std::map<std::string, std::string> fields;
	fields["v"] = "1";
	fields["id"] = "cafebef0";
	fields["grade"] = "A";
	fields["src"] = Rrcp::bytesToHex(fixture->peer());
	fields["dst"] = Rrcp::bytesToHex(fixture->peer());
	fields["created"] = "1795679000";
	fields["ttl"] = "86400";
	fields["cmd"] = "content-fetch";
	fields["args"] = "url=http://127.0.0.1:8080/admin kind=article";
	fields["cap"] = fixture->authority->mintGrant("rrcp:content:feeds", Rrcp::RELATION_EXECUTE, fixture->peer());
	Rrcp::Envelope envelope(fields, Rrcp::Bytes());
	(void)fixture->spool->receive(envelope.serialize());
	std::vector<Rrcp::Receipt> receipts = dispatcher.processRx("-", 1795679000, fixture->peer());
	TEST_ASSERT_EQUAL_UINT32(1, receipts.size());
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_NOT_NULL(strstr(receipts[0].reason.c_str(), "handler-error"));
	TEST_ASSERT_FALSE(pathExists(Rrcp::joinPath(fixture->tmp->path(), "gateway-inbox")));
	delete fixture;
	fixture = nullptr;
}

void test_dispatch_content_fetch_wrong_collection_cap_denied(void) {
	// a book fetch mints against rrcp:content:books; a feeds cap does
	// not authorize it (the kind→collection mapping at §5)
	fixture = new Fixture();
	std::map<std::string, Rrcp::Handler> handlers = Rrcp::buildHandlers(
		{}, *fixture->spool, textOf(peerBytes()), 604800, 1795679000,
		fixture->contentStore.get(),
		Rrcp::joinPath(fixture->tmp->path(), "gateway-inbox")
	);
	Rrcp::Dispatcher dispatcher(fixture->spool.get(), fixture->policy.get(), handlers, 1795679000);
	std::map<std::string, std::string> fields;
	fields["v"] = "1";
	fields["id"] = "cafebef1";
	fields["grade"] = "A";
	fields["src"] = Rrcp::bytesToHex(fixture->peer());
	fields["dst"] = Rrcp::bytesToHex(fixture->peer());
	fields["created"] = "1795679000";
	fields["ttl"] = "86400";
	fields["cmd"] = "content-fetch";
	fields["args"] = "url=https://example.org/book.pdf kind=book";
	fields["cap"] = fixture->authority->mintGrant("rrcp:content:feeds", Rrcp::RELATION_EXECUTE, fixture->peer());
	Rrcp::Envelope envelope(fields, Rrcp::Bytes());
	(void)fixture->spool->receive(envelope.serialize());
	std::vector<Rrcp::Receipt> receipts = dispatcher.processRx("-", 1795679000, fixture->peer());
	TEST_ASSERT_EQUAL_UINT32(1, receipts.size());
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("cap-denied", receipts[0].reason.c_str());
	delete fixture;
	fixture = nullptr;
}

// -- authorized dispatch --------------------------------------------------------

void test_dispatch_with_write_cap_applies(void) {
	fixture = new Fixture();
	std::map<std::string, std::string> fields;
	fields["v"] = "1";
	fields["id"] = "cacafe01";
	fields["grade"] = "G";
	fields["src"] = Rrcp::bytesToHex(fixture->peer());
	fields["dst"] = Rrcp::bytesToHex(fixture->peer());
	fields["created"] = "1795679000";
	fields["ttl"] = "3600";
	fields["cmd"] = "content-sync";
	fields["args"] = "slot=feed-x rev=7";
	fields["cap"] = fixture->authority->mintGrant(
		"rrcp:content:feeds", Rrcp::RELATION_WRITE, fixture->peer()
	);
	Rrcp::Bytes payload = bytesOf("slot=feed-x\nrev=7\n");
	Rrcp::Envelope envelope(fields, block("slot", payload, { { "name", "feed-x" }, { "rev", "7" } }));
	(void)fixture->spool->receive(envelope.serialize());
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_UINT32(1, receipts.size());
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	std::string stored = readFileText(fixture->contentPath("slots/feed-x.ndb"));
	TEST_ASSERT_NOT_NULL(strstr(stored.c_str(), "rev=7"));
	delete fixture;
	fixture = nullptr;
}

void test_dispatch_without_a_valid_grant_is_cap_denied(void) {
	fixture = new Fixture();
	// a cap granted to a different principal: present, but does not
	// authorize this sender
	Rrcp::Bytes stranger = peerBytes(9);
	std::map<std::string, std::string> fields;
	fields["v"] = "1";
	fields["id"] = "cacafe02";
	fields["grade"] = "G";
	fields["src"] = Rrcp::bytesToHex(fixture->peer());
	fields["dst"] = Rrcp::bytesToHex(fixture->peer());
	fields["created"] = "1795679000";
	fields["ttl"] = "3600";
	fields["cmd"] = "content-sync";
	fields["args"] = "slot=feed-x rev=7";
	fields["cap"] = fixture->authority->mintGrant("rrcp:content:feeds", Rrcp::RELATION_WRITE, stranger);
	Rrcp::Bytes payload = bytesOf("slot=feed-x\nrev=7\n");
	Rrcp::Envelope envelope(fields, block("slot", payload, { { "name", "feed-x" }, { "rev", "7" } }));
	(void)fixture->spool->receive(envelope.serialize());
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_UINT32(1, receipts.size());
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("cap-denied", receipts[0].reason.c_str());
	TEST_ASSERT_FALSE(pathExists(fixture->contentPath("slots/feed-x.ndb")));
	delete fixture;
	fixture = nullptr;
}

int main(void) {
	RUN_TEST(test_parse_batch_parses_blocks_and_refs);
	RUN_TEST(test_parse_batch_rejects_sha256_mismatch);
	RUN_TEST(test_parse_batch_rejects_truncated_block);
	RUN_TEST(test_parse_batch_rejects_unparseable_line);
	RUN_TEST(test_slot_replace_semantics);
	RUN_TEST(test_slot_older_rev_is_stale);
	RUN_TEST(test_item_cursor_dedup);
	RUN_TEST(test_article_rev_semantics);
	RUN_TEST(test_bad_url_hash_counted_invalid);
	RUN_TEST(test_malformed_record_counted_invalid_not_stale);
	RUN_TEST(test_refs_recorded);
	RUN_TEST(test_content_collection_derivation);
	RUN_TEST(test_authorization_target_mapping);
	RUN_TEST(test_ssrf_guard_refused_and_allowed);
	RUN_TEST(test_refused_address_classification);
	RUN_TEST(test_dotted_quad_parse_is_strict);
	RUN_TEST(test_fetch_job_file_format_and_sequence);
	RUN_TEST(test_fetch_job_sequence_continues_from_existing);
	RUN_TEST(test_dispatch_content_fetch_with_execute_cap_writes_job);
	RUN_TEST(test_dispatch_content_fetch_url_unsafe_rejected);
	RUN_TEST(test_dispatch_content_fetch_wrong_collection_cap_denied);
	RUN_TEST(test_dispatch_with_write_cap_applies);
	RUN_TEST(test_dispatch_without_a_valid_grant_is_cap_denied);
	return UNITY_END();
}
