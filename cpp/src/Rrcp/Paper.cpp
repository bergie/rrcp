/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Sealed LXMF Paper Message seal/unseal — SPEC.md §9 (``cmd=lxm``).
 * Canonical implementation: python/rrcp/paper.py.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Paper.h"

#include <cctype>

#include <cstring>

#include "Base64.h"
#include "Bytes.h"
#include "Sha256.h"

#include <microReticulum/Reticulum.h>

namespace Rrcp {

	// RNS::Bytes ↔ Rrcp::Bytes seam conversions for the microReticulum
	// cryptography calls (mirrors Auth.cpp's seam helpers).
	RNS::Bytes toRns(const Bytes& data) {
		return RNS::Bytes(data.data(), data.size());
	}

	Bytes fromRns(const RNS::Bytes& data) {
		return Bytes(data.data(), data.data() + data.size());
	}

	namespace {

		Bytes bytesOf(const std::string& text) {
			return Bytes(text.begin(), text.end());
		}

		// Slice helper: Rrcp::Bytes is a plain std::vector, so the Python
		// ``mid`` idiom is spelled out here.
		Bytes slice(const Bytes& data, size_t offset, size_t length) {
			if (offset > data.size()) return Bytes();
			if (offset + length > data.size()) length = data.size() - offset;
			return Bytes(data.begin() + offset, data.begin() + offset + length);
		}

		// ---- minimal msgpack encoder (canonical umsgpack subset) ----

		// Encode a string as msgpack str (fixstr / str8 / str16 / str32).
		Bytes packStrKey(const std::string& text) {
			const size_t length = text.size();
			Bytes out;
			if (length <= 31) {
				out.push_back((uint8_t)(0xa0 | length));
			} else if (length <= 0xff) {
				out.push_back(0xd9);
				out.push_back((uint8_t)length);
			} else if (length <= 0xffff) {
				out.push_back(0xda);
				out.push_back((uint8_t)(length >> 8));
				out.push_back((uint8_t)(length & 0xff));
			} else {
				out.push_back(0xdb);
				for (int shift = 24; shift >= 0; shift -= 8) {
					out.push_back((uint8_t)((length >> shift) & 0xff));
				}
			}
			out.insert(out.end(), text.begin(), text.end());
			return out;
		}

		// Encode a string-keyed map as a msgpack map (fixmap / map16 /
		// map32) with str keys and bin values — the subset the container
		// produces; broader value types are a future need.
		Bytes packMap(const std::map<std::string, Bytes>& fields) {
			Bytes out;
			const size_t count = fields.size();
			if (count <= 15) {
				out.push_back((uint8_t)(0x80 | count));
			} else if (count <= 0xffff) {
				out.push_back(0xde);
				out.push_back((uint8_t)(count >> 8));
				out.push_back((uint8_t)(count & 0xff));
			} else {
				out.push_back(0xdf);
				for (int shift = 24; shift >= 0; shift -= 8) {
					out.push_back((uint8_t)((count >> shift) & 0xff));
				}
			}
			for (const auto& entry : fields) {
				Bytes key = packStrKey(entry.first);
				out.insert(out.end(), key.begin(), key.end());
				Bytes value = packBin(entry.second);
				out.insert(out.end(), value.begin(), value.end());
			}
			return out;
		}

		// ---- minimal msgpack frame walker (reader side) ----

		size_t readUint(const Bytes& data, size_t offset, size_t length) {
			if (offset + length > data.size()) {
				throw PaperError("truncated msgpack value");
			}
			size_t value = 0;
			for (size_t i = 0; i < length; i++) {
				value = (value << 8) | data[offset + i];
			}
			return value;
		}

		size_t skipLengthValue(const Bytes& data, size_t offset, size_t lengthSize) {
			const size_t length = readUint(data, offset + 1, lengthSize);
			const size_t next = offset + 1 + lengthSize + length;
			if (next > data.size()) {
				throw PaperError("truncated msgpack value");
			}
			return next;
		}

		size_t skipValue(const Bytes& data, size_t offset);

		size_t skipContainer(
			const Bytes& data,
			size_t offset,
			size_t headerSize,
			size_t count,
			bool isArray
		) {
			const size_t perElement = isArray ? 1 : 2;
			offset += 1 + headerSize;
			for (size_t i = 0; i < count * perElement; i++) {
				offset = skipValue(data, offset);
			}
			return offset;
		}

		// Advance past one msgpack value of any supported type. Throws
		// PaperError on truncated or unsupported frames — the container
		// only ever carries the subset upstream LXMF produces.
		size_t skipValue(const Bytes& data, size_t offset) {
			if (offset >= data.size()) {
				throw PaperError("truncated msgpack value");
			}
			const uint8_t marker = data[offset];
			if (marker <= 0x7f || (marker >= 0xe0 && marker <= 0xff)) {
				return offset + 1; // fixint / negative fixint
			}
			switch (marker) {
				case 0xc0: // nil
				case 0xc2: // false
				case 0xc3: // true
					return offset + 1;
				case 0xcc: return offset + 2;
				case 0xcd: return offset + 3;
				case 0xce: return offset + 5;
				case 0xcf: return offset + 9;
				case 0xd0: return offset + 2;
				case 0xd1: return offset + 3;
				case 0xd2: return offset + 5;
				case 0xd3: return offset + 9;
				case 0xca: return offset + 5; // float32
				case 0xcb: return offset + 9; // float64
				case 0xc4: // bin8
					return skipLengthValue(data, offset, 1);
				case 0xc5: // bin16
					return skipLengthValue(data, offset, 2);
				case 0xc6: // bin32
					return skipLengthValue(data, offset, 4);
				case 0xd9: // str8
					return skipLengthValue(data, offset, 1);
				case 0xda: // str16
					return skipLengthValue(data, offset, 2);
				case 0xdb: // str32
					return skipLengthValue(data, offset, 4);
				case 0xdc: // array16
					return skipContainer(data, offset, 2, readUint(data, offset + 1, 2), true);
				case 0xdd: // array32
					return skipContainer(data, offset, 4, readUint(data, offset + 1, 4), true);
				case 0xde: // map16
					return skipContainer(data, offset, 2, readUint(data, offset + 1, 2), false);
				case 0xdf: // map32
					return skipContainer(data, offset, 4, readUint(data, offset + 1, 4), false);
				default:
					if (marker >= 0x80 && marker <= 0x8f) { // fixmap
						return skipContainer(data, offset, 0, marker & 0x0f, false);
					}
					if (marker >= 0x90 && marker <= 0x9f) { // fixarray
						return skipContainer(data, offset, 0, marker & 0x0f, true);
					}
					if (marker >= 0xa0 && marker <= 0xbf) { // fixstr
						return offset + 1 + (marker & 0x1f);
					}
					if (marker >= 0xd4 && marker <= 0xd8) { // fixext 1/2/4/8/16
						static const uint8_t lengths[] = {2, 3, 5, 9, 17};
						return offset + 1 + lengths[marker - 0xd4];
					}
					if (marker == 0xc7 || marker == 0xc8 || marker == 0xc9) { // ext8/16/32
						const size_t lengthSize = marker == 0xc7 ? 1 : (marker == 0xc8 ? 2 : 4);
						const size_t length = readUint(data, offset + 1, lengthSize);
						return offset + 1 + lengthSize + 1 + length;
					}
					throw PaperError("unsupported msgpack marker");
			}
		}

		// Read one element at *offset* as bin or str; returns its value
		// bytes and the next offset. Strings arrive as str-format msgpack
		// only from non-canonical packers; both encodings carry UTF-8.
		std::pair<Bytes, size_t> readBytesValue(const Bytes& data, size_t offset) {
			const uint8_t marker = data[offset];
			const bool isBin = marker == 0xc4 || marker == 0xc5 || marker == 0xc6;
			const bool isStr =
				(marker >= 0xa0 && marker <= 0xbf) || marker == 0xd9 ||
				marker == 0xda || marker == 0xdb;
			if (!isBin && !isStr) {
				throw PaperError("LXMF payload element is not text or bytes");
			}
			const size_t next = skipValue(data, offset);
			const size_t headerLength =
				isStr ? (marker <= 0xbf ? 1 : (marker == 0xd9 ? 2 : (marker == 0xda ? 3 : 5)))
					: (marker == 0xc4 ? 2 : (marker == 0xc5 ? 3 : 5));
			return {
				Bytes(data.begin() + offset + headerLength, data.begin() + next),
				next,
			};
		}

		// Big-endian float64 from a msgpack 0xcb value region.
		double readFloat64(const Bytes& data, size_t offset) {
			if (offset + 9 > data.size() || data[offset] != 0xcb) {
				throw PaperError("LXMF timestamp is not a float64");
			}
			uint64_t bits = 0;
			for (size_t i = 0; i < 8; i++) {
				bits = (bits << 8) | data[offset + 1 + i];
			}
			double value;
			std::memcpy(&value, &bits, sizeof(value));
			return value;
		}

		// The fixarray header for a four-element payload.
		constexpr uint8_t FIXARRAY4 = 0x94;

		// Base64url decode with padding tolerance (the lxm:// URI strips
		// '='; the raw form keeps it).
		Bytes base64urlDecodeLenient(const Bytes& body) {
			std::string text(body.begin(), body.end());
			while (text.size() % 4 != 0) {
				text += '=';
			}
			return base64urlDecode(text);
		}

	} // namespace

	Bytes deliveryDestinationHash(const RNS::Identity& identity) {
		return fromRns(
			RNS::Destination::hash_from_name_and_identity(PAPER_DELIVERY_FULL_NAME, identity)
		);
	}

	Bytes packBin(const Bytes& data) {
		const size_t length = data.size();
		Bytes out;
		if (length <= 0xff) {
			out.push_back(0xc4);
			out.push_back((uint8_t)length);
		} else if (length <= 0xffff) {
			out.push_back(0xc5);
			out.push_back((uint8_t)(length >> 8));
			out.push_back((uint8_t)(length & 0xff));
		} else {
			out.push_back(0xc6);
			for (int shift = 24; shift >= 0; shift -= 8) {
				out.push_back((uint8_t)((length >> shift) & 0xff));
			}
		}
		out.insert(out.end(), data.begin(), data.end());
		return out;
	}

	Bytes packPayload(
		double timestamp,
		const Bytes& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields
	) {
		// float64 big-endian (msgpack canonical float encoding)
		uint64_t bits;
		std::memcpy(&bits, &timestamp, sizeof(bits));
		Bytes timestampBytes = {0xcb};
		for (int shift = 56; shift >= 0; shift -= 8) {
			timestampBytes.push_back((uint8_t)((bits >> shift) & 0xff));
		}
		const Bytes elements[4] = {
			timestampBytes,
			packBin(title),
			packBin(content),
			packMap(fields),
		};
		Bytes out;
		out.push_back(FIXARRAY4);
		for (const Bytes& element : elements) {
			out.insert(out.end(), element.begin(), element.end());
		}
		return out;
	}

	Bytes packLxmf(
		const RNS::Identity& recipient,
		const RNS::Identity& sender,
		const std::string& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields,
		double timestamp
	) {
		const Bytes destHash = deliveryDestinationHash(recipient);
		const Bytes sourceHash = fromRns(sender.hash());
		const Bytes packedPayload = packPayload(timestamp, bytesOf(title), content, fields);
		Bytes hashedPart(destHash);
		hashedPart.insert(hashedPart.end(), sourceHash.begin(), sourceHash.end());
		hashedPart.insert(hashedPart.end(), packedPayload.begin(), packedPayload.end());
		const Bytes messageHash = fromRns(RNS::Identity::full_hash(toRns(hashedPart)));
		Bytes signedPart(hashedPart);
		signedPart.insert(signedPart.end(), messageHash.begin(), messageHash.end());
		const Bytes signature = fromRns(sender.sign(toRns(signedPart)));
		Bytes out(destHash);
		out.insert(out.end(), sourceHash.begin(), sourceHash.end());
		out.insert(out.end(), signature.begin(), signature.end());
		out.insert(out.end(), packedPayload.begin(), packedPayload.end());
		return out;
	}

	Bytes seal(
		const RNS::Identity& recipient,
		const RNS::Identity& sender,
		const std::string& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields,
		double timestamp
	) {
		const Bytes packed = packLxmf(recipient, sender, title, content, fields, timestamp);
		// identity-level encryption (ephemeral X25519 for the recipient's
		// key); skipping Destination.encrypt avoids the ratchet-table
		// lookup so sealing works without a running Reticulum instance
		const Bytes encrypted =
			fromRns(recipient.encrypt(toRns(slice(packed, PAPER_DESTINATION_LENGTH, packed.size() - PAPER_DESTINATION_LENGTH))));
		Bytes out(packed.begin(), packed.begin() + PAPER_DESTINATION_LENGTH);
		out.insert(out.end(), encrypted.begin(), encrypted.end());
		return out;
	}

	std::string sealUri(const Bytes& packet) {
		// padding stripped, matching the upstream as_uri() representation
		std::string encoded = base64urlEncode(packet);
		while (!encoded.empty() && encoded.back() == '=') {
			encoded.pop_back();
		}
		return std::string(PAPER_URI_PREFIX) + encoded;
	}

	Bytes packBinArray(const std::vector<Bytes>& elements) {
		Bytes out;
		const size_t count = elements.size();
		if (count <= 15) {
			out.push_back((uint8_t)(0x90 | count));
		} else if (count <= 0xffff) {
			out.push_back(0xdc);
			out.push_back((uint8_t)(count >> 8));
			out.push_back((uint8_t)(count & 0xff));
		} else {
			out.push_back(0xdd);
			for (int shift = 24; shift >= 0; shift -= 8) {
				out.push_back((uint8_t)((count >> shift) & 0xff));
			}
		}
		for (const Bytes& element : elements) {
			Bytes bin = packBin(element);
			out.insert(out.end(), bin.begin(), bin.end());
		}
		return out;
	}

	std::vector<Bytes> msgpackArrayElements(const Bytes& data) {
		if (data.empty()) {
			throw PaperError("empty msgpack payload");
		}
		const uint8_t marker = data[0];
		size_t count = 0;
		size_t offset = 1;
		if (marker >= 0x90 && marker <= 0x9f) {
			count = marker & 0x0f;
		} else if (marker == 0xdc) {
			count = readUint(data, 1, 2);
			offset = 3;
		} else if (marker == 0xdd) {
			count = readUint(data, 1, 4);
			offset = 5;
		} else {
			throw PaperError("not a msgpack array");
		}
		std::vector<Bytes> elements;
		elements.reserve(count);
		for (size_t i = 0; i < count; i++) {
			const size_t next = skipValue(data, offset);
			// each element is a msgpack bin wrapping one raw delta payload:
			// decode it so the batch dispatch iterates the raw operations
			Bytes slice(data.begin() + offset, data.begin() + next);
			if (!slice.empty() && slice[0] >= 0xc4 && slice[0] <= 0xc6) {
				const size_t headerLength = slice[0] == 0xc4 ? 2 : (slice[0] == 0xc5 ? 3 : 5);
				slice.assign(slice.begin() + headerLength, slice.end());
			}
			elements.push_back(slice);
			offset = next;
		}
		if (offset != data.size()) {
			throw PaperError("trailing bytes after msgpack array");
		}
		return elements;
	}

	Bytes parsePayload(const Bytes& payload) {
		// whitespace-trimmed text form is the lxm:// URI
		size_t start = 0;
		while (start < payload.size() && std::isspace(payload[start])) start++;
		size_t end = payload.size();
		while (end > start && std::isspace(payload[end - 1])) end--;
		const std::string text(payload.begin() + start, payload.begin() + end);
		if (text.size() >= 6 && text.compare(0, 6, PAPER_URI_PREFIX) == 0) {
			Bytes filtered;
			for (size_t i = 6; i < text.size(); i++) {
				// stray '/' characters are tolerated, matching the
				// upstream reference's lenient decoding
				if (text[i] != '/') {
					filtered.push_back((uint8_t)text[i]);
				}
			}
			Bytes decoded = base64urlDecodeLenient(filtered);
			if (decoded.size() < PAPER_MIN_PACKET_LENGTH) {
				throw PaperError("malformed lxm:// URI payload");
			}
			return decoded;
		}
		if (payload.size() < PAPER_MIN_PACKET_LENGTH) {
			throw PaperError("paper payload too short");
		}
		return payload;
	}

	UnsealedPaper unseal(
		const Bytes& payload,
		const RNS::Identity& localIdentity,
		const IdentityResolver& resolver
	) {
		const Bytes packet = parsePayload(payload);
		const Bytes destHash(packet.begin(), packet.begin() + PAPER_DESTINATION_LENGTH);
		const RNS::Bytes decrypted = localIdentity.decrypt(toRns(slice(packet, PAPER_DESTINATION_LENGTH, packet.size() - PAPER_DESTINATION_LENGTH)));
		if (!decrypted || decrypted.size() < PAPER_SIGNATURE_LENGTH) {
			throw PaperError("paper packet does not decrypt under this node");
		}
		const Bytes plaintext = fromRns(decrypted);
		const Bytes sourceHash = slice(plaintext, 0, PAPER_DESTINATION_LENGTH);
		const Bytes signature = slice(plaintext, PAPER_DESTINATION_LENGTH, PAPER_SIGNATURE_LENGTH);
		const Bytes packedPayload = slice(plaintext, PAPER_DESTINATION_LENGTH + PAPER_SIGNATURE_LENGTH, plaintext.size() - PAPER_DESTINATION_LENGTH - PAPER_SIGNATURE_LENGTH);

		// decode the LXMF payload container: [timestamp, title, content,
		// fields(, stamp)]
		if (packedPayload.empty() || (packedPayload[0] & 0xf0) != 0x90) {
			throw PaperError("paper payload is not a msgpack LXMF payload");
		}
		const size_t elementCount = packedPayload[0] & 0x0f;
		if (elementCount < 4) {
			throw PaperError("paper payload is not a LXMF message");
		}
		size_t offset = 1;
		const double timestamp = readFloat64(packedPayload, offset);
		offset = skipValue(packedPayload, offset);
		Bytes titleBytes;
		Bytes content;
		std::tie(titleBytes, offset) = readBytesValue(packedPayload, offset);
		std::tie(content, offset) = readBytesValue(packedPayload, offset);
		// element 3: the fields map — kept as its raw slice
		const size_t fieldsOffset = offset;
		offset = skipValue(packedPayload, offset);
		const Bytes fieldsRaw = slice(packedPayload, fieldsOffset, offset - fieldsOffset);
		// element 4: the stamp — when present, the signed container is the
		// canonically re-encoded stamp-free four-element payload (§5.7.1).
		// Re-encoding is just the fixarray header plus the first four raw
		// element slices: each element's encoding is independent of the
		// array framing, so the slices reassemble byte-identically.
		Bytes signedPayload = packedPayload;
		if (elementCount > 4) {
			Bytes reEncoded;
			reEncoded.push_back(FIXARRAY4);
			size_t sliceOffset = 1;
			for (size_t i = 0; i < 4; i++) {
				const size_t next = skipValue(packedPayload, sliceOffset);
				reEncoded.insert(
					reEncoded.end(),
					packedPayload.begin() + sliceOffset,
					packedPayload.begin() + next
				);
				sliceOffset = next;
			}
			signedPayload = reEncoded;
		}

		UnsealedPaper result;
		result.destHash = destHash;
		result.sourceHash = sourceHash;
		result.signature = signature;
		result.timestamp = timestamp;
		result.title = std::string(titleBytes.begin(), titleBytes.end());
		result.content = content;
		result.fieldsRaw = fieldsRaw;

		// signature over hashed_part ‖ full_hash(hashed_part), where
		// hashed_part = dest_hash ‖ source_hash ‖ packed_payload
		Bytes hashedPart(destHash);
		hashedPart.insert(hashedPart.end(), sourceHash.begin(), sourceHash.end());
		hashedPart.insert(hashedPart.end(), signedPayload.begin(), signedPayload.end());
		const Bytes messageHash = fromRns(RNS::Identity::full_hash(toRns(hashedPart)));
		Bytes signedPart(hashedPart);
		signedPart.insert(signedPart.end(), messageHash.begin(), messageHash.end());
		if (resolver) {
			RNS::Identity sender = resolver(sourceHash);
			if (sender) {
				result.signatureValid = sender.validate(toRns(signature), toRns(signedPart)) ? 1 : 0;
			}
		}
		return result;
	}

}
