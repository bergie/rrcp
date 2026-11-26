This repository is for reference implementations of the RRCP spec (`SPEC.md`).

Each implementation should be written in a way that is idiomatic to that language. For example, the JavaScript implementation should be a modern ES module with JsDoc TypeScript annotations, written in a way that works on both browsers and typical server-side runtimes (like Node.js and Deno).

Just like with Reticulum, the Python implementation should be considered canonical, and other language ports should ensure interoperability with it.

We should generally avoid 3rd party dependencies. The core protocol (priority grades, envelope codec, spool directories, sync manifests) fits inside each language's standard library. Transport adapters will need the language's primary Reticulum implementation: `rns` for Python, `@reticulum/*` for JavaScript, and microReticulum for C++. Authorization is Dacar from the start: the mesh frequently bridges to the open internet, so the envelope `cap` token is mandatory and enforced on receivers (SPEC.md §3.1, §5). There is no test bypass in library code — test fixtures provision real Dacar namespaces, issuer keysets, and grants. A sync share is a Dacar object (`rrcp:sync:<share>`) with `read` and `write` relations; each envelope carries the cap for exactly the relation its `cmd` requires.

Eventually all three implementations will live here: `python/`, `javascript/`, and `cpp/` (microReticulum-class MCU nodes, mirroring the Dacar repository's CMake + PlatformIO layout).

The JavaScript implementation must stay browser-portable in the spirit of isomorphic-git: all filesystem access goes through an injectable filesystem adapter (under `javascript/src/fs/`, Node adapter first), and hashing/serialization comes from `@reticulum/core` exports rather than Node-only modules, so the sync engine, spool, and envelope codec run unchanged in a browser. Transport stays behind a convergence-layer interface so a Node TCP adapter and a future browser WebSocket adapter share everything above them.
