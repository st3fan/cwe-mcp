"""Local HTTP readiness. Docker retains all probe output, even on failure."""

import os
from http.client import HTTPConnection, HTTPException

try:
    port = int(os.environ.get("CWE_MCP_HTTP_PORT", "8000"))
    auth = "Bearer " + os.environ["CWE_MCP_BEARER_TOKEN"]
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    connection.request("GET", "/healthz", headers={"Authorization": auth})
    response = connection.getresponse()
    ready = response.status == 200 and response.read(6) == b"ready"
except HTTPException, KeyError, OSError, ValueError, OverflowError:
    ready = False

raise SystemExit(0 if ready else 1)
