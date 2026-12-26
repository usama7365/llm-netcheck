"""Print which real Python clients can reach the APIs. A wrong key is fine: it proves a connection."""
import sys

import anthropic
import httpx
import openai
import requests


def reaches(call):
    try:
        call()
    except (openai.AuthenticationError, anthropic.AuthenticationError):
        return True
    except (openai.APIConnectionError, anthropic.APIConnectionError, httpx.TransportError,
            requests.exceptions.ConnectionError):
        return False
    return True


def openai_sdk():
    openai.OpenAI(api_key="wrong", max_retries=0).models.list()


def anthropic_sdk():
    anthropic.Anthropic(api_key="wrong", max_retries=0).models.list()


results = {
    "openai": reaches(openai_sdk),
    "anthropic": reaches(anthropic_sdk),
    "httpx": reaches(lambda: httpx.get("https://api.openai.com/v1/models")),
    "requests": reaches(lambda: requests.get("https://api.openai.com/v1/models", timeout=20)),
}
print(results)
expected = sys.argv[1] == "yes"
sys.exit(0 if all(value == expected for value in results.values()) else 1)
