"""Reach a server whose root breaks Python 3.13's strict rules, with and without truststore."""
import http.server
import ssl
import sys
import threading

import httpx
import requests
import truststore

server = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("leaf.pem", "leaf.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
URL = f"https://localhost:{server.server_port}/"


def reaches(call):
    try:
        return call().status_code == 200
    except (httpx.ConnectError, requests.exceptions.SSLError) as error:
        print("  refused:", str(error).split("verify failed: ")[-1][:60])
        return False


# The file is trusted, so only the strict rules can refuse it.
trusted = ssl.create_default_context(cafile="ca.pem")
assert not reaches(lambda: httpx.get(URL, verify=trusted))
assert not reaches(lambda: requests.get(URL, verify="ca.pem"))
trusted.verify_flags &= ~ssl.VERIFY_X509_STRICT
assert reaches(lambda: httpx.get(URL, verify=trusted))

truststore.inject_into_ssl()
expected = sys.platform in ("win32", "darwin")
assert reaches(lambda: httpx.get(URL)) is expected
assert reaches(lambda: requests.get(URL)) is expected
print(f"  truststore on {sys.platform}:", "connected" if expected else "still refused")
