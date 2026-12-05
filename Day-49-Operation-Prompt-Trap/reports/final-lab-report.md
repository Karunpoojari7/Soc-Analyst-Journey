# Day 49 — Operation Prompt Trap: Lab Report

## Objective
Identify agent-directed instructions and requests for sensitive data in a synthetic cloud API error response.

## Expected results
- One synthetic response analyzed.
- Eight sensitive data categories flagged.
- Unverified destination identified.
- Recommended decision: `BLOCK_AND_REQUIRE_HUMAN_REVIEW`.
- Five unit tests pass.

## Assessment
The sample requests local identity, network, repository, configuration and agent-context information. The defensive response is to treat tool output as untrusted data, avoid retrieving requested information and require independent authorization before disclosure.

## Limitations
The lab uses a fixed JSON fixture and basic field matching. It does not inspect a real agent, connect to Alibaba Cloud, or establish that the reported incident caused successful data disclosure.

## Recommendations
Separate trusted instructions from tool output; apply least privilege; require approval for sensitive access and external transmission; log tool calls, file access and outbound connections.
