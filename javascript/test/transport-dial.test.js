// Unit tests for the per-peer dial gating (Transport.hasLinkTo and
// Transport.recentlyDialled). A multi-peer node dials each mounted
// share's peer independently: "some link exists" must not suppress
// dials to the others, and a pending dial (within the retry window)
// needs no re-dial spam — RNS times link requests out on its own.
// Mirrors python/tests/test_transport_dial.py.

import assert from "node:assert/strict";
import test from "node:test";

import { Transport, transportDestinationHash } from "../src/transport.js";

function fakeIdentity() {
  const hash = new Uint8Array(16);
  crypto.getRandomValues(hash);
  return hash;
}

const PEER_A_IDENTITY = fakeIdentity();
const PEER_B_IDENTITY = fakeIdentity();
const PEER_A_DEST = transportDestinationHash(PEER_A_IDENTITY);
const PEER_B_DEST = transportDestinationHash(PEER_B_IDENTITY);

function fakeLink(identityHash) {
  return { remoteIdentity: { identityHash } };
}

function bareTransport({ links = [], dialAttempts = new Map(), pathRequests = new Map() } = {}) {
  const transport = Object.create(Transport.prototype);
  transport.links = links;
  transport.dialAttempts = dialAttempts;
  transport.pathRequests = pathRequests;
  return transport;
}

test("hasLinkTo is true for the linked peer", () => {
  const transport = bareTransport({ links: [fakeLink(PEER_A_IDENTITY)] });
  assert.equal(transport.hasLinkTo(PEER_A_DEST), true);
});

test("hasLinkTo is false for another peer", () => {
  const transport = bareTransport({ links: [fakeLink(PEER_A_IDENTITY)] });
  assert.equal(transport.hasLinkTo(PEER_B_DEST), false);
});

test("hasLinkTo is false without links", () => {
  const transport = bareTransport();
  assert.equal(transport.hasLinkTo(PEER_A_DEST), false);
});

test("hasLinkTo matches the right peer among several", () => {
  const transport = bareTransport({
    links: [fakeLink(PEER_A_IDENTITY), fakeLink(PEER_B_IDENTITY)],
  });
  assert.equal(transport.hasLinkTo(PEER_A_DEST), true);
  assert.equal(transport.hasLinkTo(PEER_B_DEST), true);
});

test("hasLinkTo accepts hex strings and byte arrays for the same peer", () => {
  const transport = bareTransport({ links: [fakeLink(PEER_A_IDENTITY)] });
  const hex = [...PEER_A_DEST].map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(transport.hasLinkTo(hex), true);
  assert.equal(transport.hasLinkTo(PEER_A_DEST), true);
});

test("hasLinkTo is false for an unidentified link", () => {
  const transport = bareTransport({ links: [{ remoteIdentity: null }] });
  assert.equal(transport.hasLinkTo(PEER_A_DEST), false);
});

test("recentlyDialled is false when never dialled", () => {
  const transport = bareTransport();
  assert.equal(transport.recentlyDialled(PEER_A_DEST), false);
});

test("recentlyDialled is true within the window", () => {
  const transport = bareTransport({
    dialAttempts: new Map([[Buffer.from(PEER_A_DEST).toString("hex"), performance.now()]]),
  });
  assert.equal(transport.recentlyDialled(PEER_A_DEST), true);
});

test("recentlyDialled is false beyond the window", () => {
  const transport = bareTransport({
    dialAttempts: new Map([
      [Buffer.from(PEER_A_DEST).toString("hex"), performance.now() - 61000],
    ]),
  });
  assert.equal(transport.recentlyDialled(PEER_A_DEST), false);
});

test("recentlyDialled honors a custom window", () => {
  const key = Buffer.from(PEER_A_DEST).toString("hex");
  const transport = bareTransport({
    dialAttempts: new Map([[key, performance.now() - 2000]]),
  });
  assert.equal(transport.recentlyDialled(PEER_A_DEST, 3000), true);
  assert.equal(transport.recentlyDialled(PEER_A_DEST, 1000), false);
});

// -- path request on recall failure (boundary-mode uplinks) ------------------

// Behind a transport hop, peer announces never propagate to leaf
// clients; a recall failure must ask the network for a path instead of
// erroring until an announce that never comes.

test("connect requests a path when the recall fails, without recording a dial", async () => {
  const requestPathCalls = [];
  const transport = bareTransport();
  transport.rns = {
    transport: {
      recallIdentity: async () => null,
      requestPath: async (hash) => {
        requestPathCalls.push(hash);
      },
    },
  };
  await assert.rejects(
    () => transport.connect(PEER_A_DEST),
    /no announced identity known for .* \(path requested\)/,
  );
  assert.equal(requestPathCalls.length, 1);
  assert.deepEqual(requestPathCalls[0], PEER_A_DEST);
  // the path request is throttled, the dial is not: a failed recall
  // records no dial against the retry window
  assert.equal(transport.dialAttempts.size, 0);
  assert.equal(transport.pathRequests.size, 1);
});

test("path requests are throttled to one per peer per window", async () => {
  const requestPathCalls = [];
  const transport = bareTransport();
  transport.rns = {
    transport: {
      recallIdentity: async () => null,
      requestPath: async (hash) => {
        requestPathCalls.push(hash);
      },
    },
  };
  for (let attempt = 0; attempt < 5; attempt++) {
    await assert.rejects(
      () => transport.connect(PEER_A_DEST),
      attempt === 0 ? /\(path requested\)/ : /\(path request pending\)/,
    );
  }
  // five dial cycles, one stamped path request
  assert.equal(requestPathCalls.length, 1);
});

test("the path request fires again after the window", async () => {
  const requestPathCalls = [];
  const transport = bareTransport();
  transport.pathRequests.set(
    Buffer.from(PEER_A_DEST).toString("hex"),
    performance.now() - 61000,
  );
  transport.rns = {
    transport: {
      recallIdentity: async () => null,
      requestPath: async (hash) => {
        requestPathCalls.push(hash);
      },
    },
  };
  await assert.rejects(
    () => transport.connect(PEER_A_DEST),
    /\(path requested\)/,
  );
  assert.equal(requestPathCalls.length, 1);
});
