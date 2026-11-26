This repository is for reference implementations of the RRCP spec (`SPEC.md`).

Each implementation should be written in a way that is idiomatic to that language. For example, the JavaScript implementation should be a modern ES module with JsDoc TypeScript annotations, written in a way that works on both browsers and typical server-side runtimes (like Node.js and Deno).

Just like with Reticulum, the Python implementation should be considered canonical, and other language ports should ensure interoperability with it.

We should generally avoid 3rd party dependencies. The core protocol (priority grades, envelope codec, spool directories, sync manifests) fits inside each language's standard library. Transport adapters will need the language's primary Reticulum implementation: `rns` for Python, `@reticulum/*` for JavaScript, and microReticulum for C++. Eventually all three implementations will live here: `python/`, `javascript/`, and `cpp/` (microReticulum-class MCU nodes, mirroring the Dacar repository's CMake + PlatformIO layout).
