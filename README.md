# llm-netcheck

[![CI](https://github.com/usama7365/llm-netcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/usama7365/llm-netcheck/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/llm-netcheck)](https://www.npmjs.com/package/llm-netcheck)
![No dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![MIT](https://img.shields.io/badge/license-MIT-lightgrey)](https://github.com/usama7365/llm-netcheck/blob/main/LICENSE)

**The agent works on your laptop. On the customer's network you get this:**

```
Error: self-signed certificate in certificate chain
```

Run one command on the machine that has the problem:

```sh
npx llm-netcheck
```

```
FAIL api.openai.com  direct, 137 ms
     the connection is opened and re-signed by "Example Corp Inspection", which is not trusted by: Node.js, Python httpx (openai, anthropic), Python requests
       -> save the certificates this computer trusts: npx llm-netcheck --save-ca company-ca.pem
       -> Node.js: NODE_EXTRA_CA_CERTS=/full/path/company-ca.pem
       -> Python httpx (openai, anthropic): SSL_CERT_FILE=/full/path/company-ca.pem
       -> Python requests: REQUESTS_CA_BUNDLE=/full/path/company-ca.pem
```

It needs no API key, sends no prompt, and has no dependencies. Node.js 22.15 or newer.

## What it finds

| Problem | What you see without it |
| --- | --- |
| The company opens and re-signs TLS (Zscaler, Netskope and others), and your client does not trust it | `SELF_SIGNED_CERT_IN_CHAIN`, `unable to verify the first certificate`, `CERTIFICATE_VERIFY_FAILED` |
| `SSL_CERT_FILE` holds only the company certificate, so public sites stop working | `unable to get local issuer certificate` |
| The browser has a proxy, the terminal does not | timeouts, `ENOTFOUND` |
| The proxy wants a login, refuses the host, or is gone | `407`, `403`, `ECONNREFUSED` |
| `HTTPS_PROXY` is set, but Node.js ignores it by default | `fetch failed` |
| A firewall drops the larger TLS hello of post-quantum key exchange, [as in this report](https://github.com/anomalyco/opencode/issues/60399) | it hangs, while `curl` works |
| A block page answers in place of the API | `Unexpected token '<'` |
| Something buffers the stream | the answer arrives all at once |

Each client keeps its own list of trusted certificates, so one can work while another fails on the
same machine. llm-netcheck judges Node.js, Python httpx (used by the `openai` and `anthropic`
packages) and Python requests separately, with your environment variables.

## Use

```sh
# api.anthropic.com, api.openai.com and generativelanguage.googleapis.com
npx llm-netcheck

# Your own endpoints: Azure, Bedrock, a gateway, an MCP server
npx llm-netcheck my-company.openai.azure.com https://mcp.example.com/mcp

# Only what a Node.js program needs
npx llm-netcheck --client node
```

| Option | Meaning |
| --- | --- |
| `--client NAME` | only judge `node`, `httpx` or `requests` (repeatable) |
| `--save-ca FILE` | write the public certificates plus those this computer already trusts |
| `--stream URL` | check that a server-sent event stream arrives live |
| `--serve PORT` | run a test stream, to put behind a proxy |
| `--timeout SEC` | how long to wait for each step (default 10) |
| `--json` | machine-readable output |

Exit codes: `0` fine, `1` problems found, `2` wrong usage.

### Does the proxy hold back streaming?

Run a test stream where your app will run, and read it from the user's side, through everything in
between:

```sh
npx llm-netcheck --serve 8080
npx llm-netcheck --stream https://app.example.com/
```

It sends ten events in five seconds. If they arrive together at the end, something buffers them.

## Is it safe to run at a customer?

- It opens connections to the hosts you name and sends one anonymous `GET` to each. It reports to
  nobody.
- `--save-ca` only writes certificates that the operating system already trusts. It never saves a
  certificate it received from the network.
- Proxy passwords are not printed.
- It never suggests turning certificate checks off, and warns when
  `NODE_TLS_REJECT_UNAUTHORIZED=0` is set.

## Limits

- It cannot run a proxy script (PAC file). It tells you the script's address, to look the proxy up.
- SOCKS, Kerberos and NTLM proxies are not supported.
- `SSL_CERT_DIR`, and a directory in `REQUESTS_CA_BUNDLE`, are not checked.
- It checks the network, not your API key, quota or region.

## Development

```sh
npm test
```

The tests need `openssl`. CI also puts a real TLS-inspecting proxy
([mitmproxy](https://mitmproxy.org)) in front of the real `openai` and `anthropic` packages, checks
that they fail, applies the fix that llm-netcheck prints, and checks that they work.

## License

[MIT](https://github.com/usama7365/llm-netcheck/blob/main/LICENSE)
