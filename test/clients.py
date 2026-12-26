"""Check which real Python clients reach the APIs. A wrong key is fine: it proves a connection.

python test/clients.py [--relaxed] CLIENT...    the clients named must connect, the others must not
"""
import ssl
import sys

import anthropic
import httpx
import httpx2
import openai
import requests

URL = "https://api.openai.com/v1/models"
expected = set(sys.argv[1:]) - {"--relaxed"}
verify = True
if "--relaxed" in sys.argv:
    # The way out that llm-netcheck prints for certificates that Python 3.13 refuses.
    verify = ssl.create_default_context()
    verify.verify_flags &= ~ssl.VERIFY_X509_STRICT


def openai_sdk():
    openai.OpenAI(api_key="wrong", max_retries=0, http_client=httpx2.Client(verify=verify)).models.list()


def anthropic_sdk():
    anthropic.Anthropic(api_key="wrong", max_retries=0, http_client=httpx2.Client(verify=verify)).models.list()


def reaches(name, call):
    try:
        call()
    except (openai.AuthenticationError, anthropic.AuthenticationError):
        pass
    except (openai.APIConnectionError, anthropic.APIConnectionError, httpx.TransportError,
            requests.exceptions.ConnectionError) as error:
        reason = str(error.__cause__ or error).split("verify failed: ")[-1].split(" (_ssl")[0]
        print(f"  {name:10} REFUSED    {reason}")
        return False
    print(f"  {name:10} connected")
    return True


clients = {
    "openai": openai_sdk,
    "anthropic": anthropic_sdk,
    "httpx": lambda: httpx.get(URL, verify=verify),
    "requests": lambda: requests.get(URL, timeout=20),
}
if "--relaxed" in sys.argv:
    del clients["requests"]
print("Python", sys.version.split()[0])
connected = {name for name, call in clients.items() if reaches(name, call)}
if connected != expected:
    sys.exit(f"expected to connect: {sorted(expected)}")
