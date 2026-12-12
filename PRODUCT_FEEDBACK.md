# Product Feedback & Developer Friction Log

**Project:** Decision Archaeology Agent  
**Services Evaluated:** Amazon Bedrock AgentCore Runtime (MCP Streamable HTTP), Python FastMCP SDK (`2025-11-25`), Amazon Neptune Serverless (`boto3` `neptunedata`), Amazon Bedrock Converse API, and Simulated Alexa+ Web App / MCP Skill Integration.

## 1. What Worked Well

1. **Stateless Streamable HTTP (`stateless_http=True`) on AgentCore Runtime:**
   * Binding FastMCP to `0.0.0.0:8000/mcp` with `stateless_http=True` maps cleanly to AgentCore's microVM model. Allowing the platform to inject and route `Mcp-Session-Id` headers eliminates the need for external Redis session stores when scaling MCP tool servers horizontally.
2. **`boto3.client('neptunedata')` Unified openCypher Execution:**
   * Using `execute_open_cypher_query(openCypherQuery=..., parameters=json.dumps(...))` over HTTPS (`:8182`) with IAM SigV4 signing avoids managing long-lived Bolt/WebSocket connection pools inside stateless MCP tool invocations.
3. **Bedrock Converse API Model Portability:**
   * The `bedrock-runtime` `converse()` API allowed us to implement a clean fallback list across `us.anthropic.claude-3-7-sonnet-20250219-v1:0`, `us.anthropic.claude-3-5-sonnet-20241022-v2:0`, and `amazon.nova-pro-v1:0` without rewriting prompt payload structures.

## 2. Friction Log & Actionable Product Suggestions

### Friction #1: MCP Protocol Version Negotiation (`2025-03-26` vs. `2025-11-25`) Across Client Harnesses
* **Issue:** Different MCP client versions and evaluation harnesses send either `2025-03-26`, `2025-06-18`, or `2025-11-25` in `initialize.params.protocolVersion` and `MCP-Protocol-Version` HTTP headers. A server that only answers one version risks failing a client that expects another, so the version matrix needs to be explicit.
* **Workaround Implemented:** We pinned `MCP_PROTOCOL_VERSION = "2025-11-25"` and added explicit version negotiation in our Streamable HTTP handler (`SUPPORTED_PROTOCOL_VERSIONS = {"2025-11-25", "2025-06-18", "2025-03-26"}`), plus exposed `MCP-Protocol-Version: 2025-11-25` in CORS `Access-Control-Expose-Headers`.
* **Recommendation for AWS / FastMCP Team:** Document the exact `MCP-Protocol-Version` header and `initialize` version matrix supported by Bedrock AgentCore Gateway, and surface version mismatch errors clearly in CloudWatch logs instead of generic 400 responses.

### Friction #2: VPC Peering & Private Subnet Reachability Between Bedrock AgentCore Runtime and Amazon Neptune Serverless
* **Issue:** Amazon Neptune Serverless endpoints are VPC-only (`:8182`) and cannot be reached from public internet microVMs without VPC ENI attachment or PrivateLink. During local development outside the VPC, `boto3.client('neptunedata')` times out unless an SSH bastion or VPN tunnel is active.
* **Workaround Implemented:**
  1. We built an explicit dual-mode store (`LIVE_AWS_NEPTUNE` when `NEPTUNE_ENDPOINT` is reachable vs. `OFFLINE_IN_MEMORY_GRAPH` for local offline testing, plus `STRICT_AWS_MODE=true` to fail fast during live AWS deployment).
  2. We parameterized `neptune-serverless-stack.yaml` with `ClientSecurityGroupId` (`SourceSecurityGroupId`) rather than wide CIDR blocks.
* **Recommendation for AWS Team:** Provide a one-click `--vpc-Resource-arn` flag in `@aws/agentcore` CLI that automatically attaches the AgentCore Runtime microVM security group to an existing Neptune Serverless cluster's inbound rule on port `8182`.

### Friction #3: FastMCP Streamable HTTP Is Not Browser-Ready Out of the Box (CORS, Health Probe, SSE)
* **Issue:** When the browser workbench (served on `:8080`) called `POST http://localhost:8000/mcp` on a default `FastMCP.run(transport="streamable-http")` server, three things broke: (1) the `OPTIONS /mcp` CORS preflight returned `405 Method Not Allowed`; (2) there was no `/health` route for a UI to probe, so the UI silently kept using its in-browser engine; (3) responses defaulted to `text/event-stream`, which a plain `fetch().json()` cannot parse. We only caught this by driving the page with a headless browser.
* **Workaround Implemented:** Wrapped `mcp.streamable_http_app()` with Starlette `CORSMiddleware` (exposing `Mcp-Session-Id` and `MCP-Protocol-Version`), added a `@mcp.custom_route("/health")`, and set `json_response=True`.
* **Recommendation for FastMCP / AgentCore Team:** Offer a documented one-line `cors=` option on `FastMCP`, ship a default health route, and document `json_response=True` for browser clients.

### Friction #4: Testing Alexa+ MCP Tool Invocations Without a Physical Echo Device in Developer Preview
* **Issue:** End-to-end voice testing against an MCP server requires either an Alexa+ Developer Preview account bound to a public HTTPS endpoint or a simulated web harness.
* **Workaround Implemented:** Following the hackathon's declared simulation path, we built the **Simulated Alexa+ Web App Experience** inside `index.html` (which dispatches real `tools/call` requests to `handle_alexa_plus_intent` on the MCP server and renders `<speak>` SSML + Web Speech synthesis) and included `alexa_plus_mcp_config.json` for connecting a live Alexa+ skill endpoint.
* **Recommendation for Alexa+ Team:** Provide a local CLI simulator (`alexa-plus mcp test --endpoint http://localhost:8000/mcp --utterance "..."`) that emulates the Alexa+ LLM orchestrator's tool selection against local Streamable HTTP MCP servers.

### Friction #5: `mcp>=1.8.0` Silently Resolves to mcp 2.x, Where `FastMCP` No Longer Exists
* **Issue:** An unpinned `mcp[cli]>=1.8.0` now installs mcp 2.x, where `mcp.server.fastmcp` was renamed to `mcp.server.mcpserver.MCPServer` and `streamablehttp_client` became `streamable_http_client`. The server then silently fell back to its built-in HTTP handler and the README client snippet raised `ImportError`.
* **Workaround Implemented:** Pinned `mcp[cli]>=1.23,<2` (1.30 supports protocol `2025-11-25`) and added a startup warning that names the fix when `FastMCP` cannot be imported.
* **Recommendation for the MCP SDK / AgentCore Team:** Call out the 1.x to 2.x rename prominently in AgentCore MCP deployment docs and starter templates, which still show 1.x imports.
