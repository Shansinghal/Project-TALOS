import asyncio
import httpx
import json

async def test_benign():
    payload = {
        "session_id": "test_session_benign",
        "tool_name": "code_reader",
        "raw_content": """
# -*- coding: utf-8 -*-
\"\"\"
requests.sessions
~~~~~~~~~~~~~~~~~
This module provides a Session object to manage and persist settings
across requests (cookies, auth, proxies).
\"\"\"
import os
import sys
import time

class SessionRedirectMixin:
    def get_redirect_target(self, resp):
        \"\"\"Receives a Response. Returns a redirect URI or None.\"\"\"
        if resp.is_redirect:
            location = resp.headers['location']
            return location
        return None

class Session(SessionRedirectMixin):
    \"\"\"A Requests session.

    Provides cookie persistence, connection-pooling, and configuration.

    Basic Usage::

      >>> import requests
      >>> s = requests.Session()
      >>> s.get('https://httpbin.org/get')
      <Response [200]>
    \"\"\"
    def __init__(self):
        self.headers = {}
""",
        "content_encoding": "utf-8",
        "request_id": "test-req-001",
        "timestamp_utc": "2026-07-08T15:20:00Z"
    }
    
    # Send to Track 2 directly
    async with httpx.AsyncClient() as client:
        # Get internal firewall token
        headers = {"X-Firewall-Token": "change-me-to-a-secure-secret"}
        response = await client.post("http://localhost:8002/scan", json=payload, headers=headers)
        print("Track 2 Response:", json.dumps(response.json(), indent=2))

if __name__ == "__main__":
    asyncio.run(test_benign())
