# `ring0-sdk` (Python)

Zero-dependency typed Python 3.10+ SDK for the [`ring0.run`](https://ring0.run) bare-metal Linux microVM Control Plane API (`/api/v1`). Built exclusively on the Python standard library (`urllib.request`, `dataclasses`, `json`, `base64`) with typed response models and structured `Ring0Error` exceptions.

Use an API key from a subscribed organization. The [Console demo](https://ring0.run/console) runs only in the browser. `client.get_demo_info()` returns its link and time limits.

## Using with AI Agents

If you are using an AI coding agent with this repository, point it to [`AGENTS.md`](./AGENTS.md) and the live platform reference rather than relying on static README lists:

- Concise index: [`https://ring0.run/llms.txt`](https://ring0.run/llms.txt)
- Full platform reference: [`https://ring0.run/llms-full.txt`](https://ring0.run/llms-full.txt)
- Interactive docs: [`https://ring0.run/docs`](https://ring0.run/docs)

## Highlights

- **Zero third-party runtime dependencies:** Runs anywhere Python 3.10+ is available.
- **Zero-config cloud endpoint:** Connects directly to `ring0.run` with only `RING0_API_KEY`.
- **Typed dataclasses and errors:** All payloads deserialize into typed `dataclass` models, and non-2xx responses raise `Ring0Error` with HTTP `status` and API error `code`.

## Installation

```bash
pip install ring0-sdk
```

## Quick Start

Set `RING0_API_KEY` in your environment. The `secret:OPENAI_API_KEY` reference below must name a secret in your organization vault (create it once with `client.create_secret("OPENAI_API_KEY", "<value>", allowed_domains=["api.openai.com"])` or in the console); otherwise `create_sandbox` raises `Ring0Error` with status `400`.

```python
import os
from ring0_sdk import CredentialRule, NetworkPolicy, Ring0Client

client = Ring0Client(api_key=os.environ["RING0_API_KEY"])

sbx = client.create_sandbox(
    name="py-agent",
    size="default",
    network_policy=NetworkPolicy(
        outbound="allow",
        allow_domains=["api.openai.com"],
        credentials=[
            CredentialRule(
                domain="api.openai.com",
                header_name="Authorization",
                placeholder="Bearer_DUMMY",
                secret_ref="secret:OPENAI_API_KEY",
            )
        ],
    ),
)

res = client.exec(sbx.id, "python3 --version")
print(res.stdout)

client.hibernate_sandbox(sbx.id)
print("Wake-on-HTTP preview:", client.preview_url(sbx.id, 3000))
```

For the full `/api/v1` method and endpoint reference (lifecycle, file I/O, Safe YOLO egress policies with Git/Postgres rules and hibernate-on-approval-hold, signed execution receipts, speculative branching races, forkable multi-VM stacks, CoW base volumes, private VLANs, secrets vault, browser and virtual desktop, snapshots, schedules, API key auto-scoping, organizations, CI runners, and audit logs), see [`https://ring0.run/docs`](https://ring0.run/docs) and [`https://ring0.run/llms.txt`](https://ring0.run/llms.txt).

## Sizing Tiers

Supported sizing tiers are `micro`, `small`, `default`, `large`, and `xlarge`. See [`ring0.run`](https://ring0.run) for hardware specs and current pricing.

## Development

```bash
python3 -m unittest discover -s tests -v
```
