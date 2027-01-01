# SecureSite — Small-Business Website Security Checker

A responsive React + Vite dashboard with a Netlify Function backend for basic, non-intrusive website security checks.

## Features
- Responsive dashboard for desktop, tablet and mobile.
- Website URL validation and explicit permission confirmation.
- HTTPS request and TLS certificate validation (through Node's standard fetch validation).
- Checks for HSTS, Content-Security-Policy, clickjacking protection, X-Content-Type-Options and Referrer-Policy.
- Server-identifying response header review.
- Limited HEAD checks for `/.env`, `/.git/HEAD`, `/backup.zip` and `/database.sql`.
- Security score, severity filters, expandable remediation guidance and downloadable text report.
- Netlify Functions deployment configuration.

## Run locally
Requires Node.js 20 or newer.

```bash
npm install
npm run dev
```

The frontend dev server does not run Netlify Functions. To test the complete scan flow locally, install the Netlify CLI and run:

```bash
npx netlify dev
```

Then open the local URL printed by Netlify CLI.

## Deploy to Netlify
1. Create a GitHub repository and upload/push this project.
2. In Netlify, choose **Add new site → Import an existing project**.
3. Connect GitHub and select this repository.
4. Build command: `npm run build`
5. Publish directory: `dist`
6. Deploy. `netlify.toml` already configures the functions directory.

No environment variables or database are required for the initial version.

## Safety and scope
Only scan websites you own or have explicit permission to assess. The function rejects local/private IP ranges, credentials in URLs and non-standard ports, and validates resolved DNS addresses before making requests. It does not exploit vulnerabilities, authenticate, crawl a site, or scan ports. Redirect responses are not followed. Sensitive-path checks are a small indicator only; a successful HEAD response does not prove that sensitive data is exposed. The score is a simple heuristic, not a recognised security rating or guarantee.

For production use, add edge-level rate limiting, request quotas, stronger network egress controls and monitoring. Serverless in-memory throttling is intentionally not presented as a reliable abuse control.
