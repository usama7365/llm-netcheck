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

![Terminal: llm-netcheck reports that the connection is re-signed by a company certificate that Node.js and Python do not trust, saves the certificates, and then reports OK](https://raw.githubusercontent.com/usama7365/llm-netcheck/main/docs/demo.gif)

It needs no API key, sends no prompt, and has no dependencies. Node.js 22.15 or newer.

**If `npx` itself fails with a certificate error,** the company certificate also blocks the download
from npm. Let `npx` use the computer's certificates:

```sh
NODE_OPTIONS=--use-system-ca npx llm-netcheck                    # macOS, Linux
$env:NODE_OPTIONS = "--use-system-ca"; npx llm-netcheck          # Windows PowerShell
```

The certificate has to be installed on the computer. If you only have it as a file, set
`NODE_EXTRA_CA_CERTS` to that file. llm-netcheck gets the same setting, so its result for Node.js is
true for programs that you start with it too. Without it, your own program still fails.

## What it finds

| Problem | What you see without it |
| --- | --- |
| The company opens and re-signs TLS (Zscaler, Netskope and others), and your client does not trust it | `SELF_SIGNED_CERT_IN_CHAIN`, `unable to verify the first certificate`, `CERTIFICATE_VERIFY_FAILED` |
| `SSL_CERT_FILE` holds only the company certificate, so public sites stop working | `unable to get local issuer certificate` |
| The company certificate is trusted, but Python 3.13 and newer refuse its format | `Basic Constraints of CA cert not marked critical`, `CA cert does not include key usage extension` |
| The browser has a proxy, the terminal does not | timeouts, `ENOTFOUND` |
| The proxy wants a login, refuses the host, or is gone | `407`, `403`, `ECONNREFUSED` |
| `HTTPS_PROXY` is set, but Node.js ignores it by default | `fetch failed`, or another certificate than `curl` gets |
| A firewall drops the larger TLS hello of post-quantum key exchange, [as in this report](https://github.com/anomalyco/opencode/issues/60399) | it hangs, while `curl` works |
| A block page answers in place of the API | `Unexpected token '<'` |
| Something buffers the stream | the answer arrives all at once |

Each client keeps its own list of trusted certificates, so one can work while another fails on the
same machine. llm-netcheck judges these separately, with your environment variables:

| `--client` | Program | Trusts by default | Variable |
| --- | --- | --- | --- |
| `node` | Node.js | a built-in list | `NODE_EXTRA_CA_CERTS` **adds** to it |
| `httpx2` | Python `openai` 2.47+ and `anthropic` 1.0+ | the computer's certificates | `SSL_CERT_FILE` **replaces** them |
| `httpx` | Python `httpx`, older `openai` and `anthropic` | a built-in list | `SSL_CERT_FILE` **replaces** it |
| `requests` | Python `requests` | a built-in list | `REQUESTS_CA_BUNDLE` **replaces** it |

A variable that replaces needs a file with the public certificates too, or every site that is not
inspected stops working.

### Without a file: use the computer's certificates

If IT has installed the company certificate on the computer, a program can use it from there:

- **Node.js:** start it with `node --use-system-ca app.js` (22.15+), or set `NODE_USE_SYSTEM_CA=1`
  (22.19+ or 24.6+).
- **Python:** [`truststore`](https://github.com/sethmlarson/truststore) does it for `requests`,
  `httpx` and others. Run `pip install truststore`, and put this at the start of your program:

  ```python
  import truststore
  truststore.inject_into_ssl()
  ```

  `openai` 2.47+ and `anthropic` 1.0+ do not need it while `SSL_CERT_FILE` is unset.

### I set the variable and it still fails

- **`NODE_USE_ENV_PROXY=1` needs Node.js 22.21+ or 24+.** Older versions ignore it, and `HTTPS_PROXY`
  with it. llm-netcheck looks at the version it runs on, so run it with the Node.js of your program.
- **Set `NODE_EXTRA_CA_CERTS` before Node.js starts.** Node.js
  [reads it once, at launch](https://nodejs.org/api/cli.html#node_extra_ca_certsfile). Setting
  `process.env.NODE_EXTRA_CA_CERTS` in your code, or loading it with `dotenv`, does nothing. Put it in
  the shell, the service file or the container.
- **Test two hosts: one that the company inspects and one that it does not.** A file with only the
  company certificate passes on the first and fails on the second. `--save-ca` writes a file that
  works for both.

  ```sh
  npx llm-netcheck api.openai.com a-host-that-is-not-inspected.example
  ```

### It worked in Python 3.12 and fails in 3.13

Python 3.13 turned on stricter certificate rules. Company root certificates have been reported to
break them, from [Zscaler](https://github.com/urllib3/urllib3/issues/5110) and from
[Netskope](https://github.com/netskopeoss/netskope-cli/issues/26). Then trusting the certificate is
not enough. The lasting fix is a corrected certificate from IT. Until then, on Windows and macOS try
`truststore` first, as above: there the system verifies, without these rules. On Linux it does not
help, because OpenSSL still verifies. There, drop only the strict rules and keep verification on:

```python
import ssl, httpx2, openai

context = ssl.create_default_context()  # reads SSL_CERT_FILE
context.verify_flags &= ~ssl.VERIFY_X509_STRICT
client = openai.OpenAI(http_client=httpx2.Client(verify=context))
```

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
| `--client NAME` | only judge `node`, `httpx2`, `httpx` or `requests` (repeatable) |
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

- It has not been run behind a real Zscaler or Netskope yet, only behind mitmproxy with certificates
  built like the reported ones. [Tell me](https://github.com/usama7365/llm-netcheck/issues) what it
  says on yours.
- It cannot run a proxy script (PAC file). It tells you the script's address, to look the proxy up.
- SOCKS, Kerberos and NTLM proxies are not supported.
- `SSL_CERT_DIR`, and a directory in `REQUESTS_CA_BUNDLE`, are not checked.
- It checks the network, not your API key, quota or region.

## Development

```sh
npm test
```

![Terminal: 15 tests pass. The openai and anthropic packages connect with Python 3.12, are refused with Python 3.14, and connect again with the fix that llm-netcheck prints](https://raw.githubusercontent.com/usama7365/llm-netcheck/main/docs/tests.gif)

The tests need `openssl`. CI also puts a real TLS-inspecting proxy
([mitmproxy](https://mitmproxy.org)) in front of the real `openai` and `anthropic` packages, checks
that they fail, applies the fix that llm-netcheck prints, and checks that they work. It does so with
a sound certificate and with the two old styles, on Python 3.12 and 3.14.

## License

[MIT](https://github.com/usama7365/llm-netcheck/blob/main/LICENSE)
