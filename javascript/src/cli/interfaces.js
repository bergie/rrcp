// RNS interface attachment for the RRCP daemon CLIs.
//
// Node-side only. reticulum-js has no interface-config reader, so the
// CLIs attach interfaces explicitly: `--tcp host:port` dials a remote
// rnsd (or peer), `--tcp-listen [host:]port` accepts inbound RNS links.
// Spawned server-side client interfaces are wired into the transport
// here, since the listening interface only emits them as events.

import { TCPClientInterface, TCPServerInterface } from "@reticulum/node";

/** @param {string} value @returns {[string, number]} */
function splitTarget(value) {
  const at = value.lastIndexOf(":");
  if (at === -1) {
    throw new Error(`expected host:port, got ${JSON.stringify(value)}`);
  }
  const host = value.slice(0, at) || "0.0.0.0";
  const port = Number(value.slice(at + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`invalid port in ${JSON.stringify(value)}`);
  }
  return [host, port];
}

/**
 * Attach `--tcp` (client) and `--tcp-listen` (server) interfaces to a
 * booted Reticulum instance.
 *
 * @param {any} rns a booted Reticulum
 * @param {{ tcp?: string[], tcpListen?: string[] }} targets
 */
export async function attachInterfaces(rns, targets) {
  for (const value of targets.tcp ?? []) {
    const [host, port] = splitTarget(value);
    const tcp = new TCPClientInterface({ host, port });
    await tcp.connect();
    rns.addInterface(tcp, true);
  }
  for (const value of targets.tcpListen ?? []) {
    const [host, port] = splitTarget(value);
    const server = new TCPServerInterface({ port, listenIp: host });
    await server.connect();
    rns.addInterface(server, true);
    server.addEventListener("connection", (/** @type {any} */ event) => {
      rns.addInterface(event.detail, true);
    });
  }
}
