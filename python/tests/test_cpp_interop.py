"""Python-to-C++ transport integration over RNS UDP loopback.

The acceptance criterion of the C++ port (work doc #3): the canonical
Python daemon flow drives the C++ node over a real Reticulum interface —
node A scans a real share directory, enqueues a small sync-manifest job
(grade A, link.request path) and a bulk sync-delta job (grade G, RNS
Resource path) carrying Dacar caps minted for A's link-attested identity,
connects to the C++ node's announced destination, and drains the spool.
The C++ node (cpp/test/tools/rrcp_node, a second full Reticulum stack in
its own process) ingests both jobs, dispatches them through its Dacar
policy, and applies the delta to its share.

The Reticulum flow runs in a subprocess (tests/_cpp_interop_driver.py):
RNS.Reticulum is a process-global singleton, and this suite already has
RNS-in-process tests, so the driver's own process owns the stack.
Skipped unless the C++ test build exists (`cmake -B build -S cpp` in the
repository root produces cpp/build/test/rrcp_node).
"""

import os
import subprocess
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(REPO_ROOT, "python", "tests", "_cpp_interop_driver.py")
CPP_NODE = os.path.join(REPO_ROOT, "cpp", "build", "test", "rrcp_node")

HAVE_CPP_NODE = os.path.isfile(CPP_NODE) and os.access(CPP_NODE, os.X_OK)


@unittest.skipUnless(HAVE_CPP_NODE, "cpp/build/test/rrcp_node not built")
class PythonToCppFolderSyncTests(unittest.TestCase):
    def test_python_to_cpp_folder_sync(self):
        result = subprocess.run(
            [sys.executable, DRIVER],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode == 77:
            self.skipTest("cpp/build/test/rrcp_node not built")
        self.assertEqual(
            result.returncode,
            0,
            "C++ interop failed:\n" + result.stdout[-4000:] + result.stderr[-2000:],
        )


if __name__ == "__main__":
    unittest.main()
