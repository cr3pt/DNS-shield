# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from __future__ import annotations

import ssl
import sys
import urllib.request

_URLS = ("http://127.0.0.1:3000/healthz", "https://127.0.0.1:3000/healthz")


def main() -> None:
    for url in _URLS:
        try:
            context = None
            if url.startswith("https"):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(url, timeout=2, context=context) as resp:
                if resp.status == 200:
                    return
        except Exception:
            continue
    sys.exit(1)


if __name__ == "__main__":
    main()
