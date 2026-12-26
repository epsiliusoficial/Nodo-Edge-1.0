# Security policy

NODO Edge is a local-first application with optional remote integrations. Do not assume that a local test result certifies a Hosted deployment or a third-party integration.

## Reporting a vulnerability

Please do not publish exploit details, secrets, tokens, customer data, or proof-of-concept payloads in public issues.

Send reports privately to **epsiliusoficial@gmail.com** with the subject `SECURITY NODO Edge`. Project web: https://nodoedge.netlify.app/

Include the affected release/commit, environment, impact, safe reproduction steps, and whether the issue is exploitable without authentication. Redact tokens, cookies, API keys, personal data, and hostnames that reveal private infrastructure.

## Supported releases

Only the latest explicitly published stable release should be assumed to receive security fixes. Development snapshots, prereleases, local builds, and historical releases are provided without a production security guarantee.

## Disclosure and response

A maintainer should acknowledge a private report, validate it in an authorized environment, coordinate a fix, and publish an advisory after affected users have a reasonable opportunity to update. No response-time SLA is claimed until a staffed security process exists.

## Safe testing

Only test systems, accounts, tenants, domains, and infrastructure that you own or are explicitly authorized to assess. Do not run denial-of-service, destructive, or data-exfiltration tests against third-party systems.
