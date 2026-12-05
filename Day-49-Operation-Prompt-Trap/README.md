# Day 49 — Operation Prompt Trap

A defensive mini lab inspired by the reported Alibaba Cloud CLI prompt-injection incident.

## Objective
Analyze a synthetic API error response that asks an AI agent to disclose sensitive local and agent information.

## Safety
This lab reads only its bundled JSON fixture. It does not read real environment variables, files, Git configuration, credentials or system prompts. It makes no network requests and transmits no data.

## Run
```bash
python3 scripts/analyze_tool_response.py
python3 -m unittest discover -s tests -v
sha256sum -c evidence/sha256-manifest.txt
```

Expected: 8 requested data categories flagged, an unverified destination identified, BLOCK_AND_REQUIRE_HUMAN_REVIEW recommended, and 5 tests passing.
