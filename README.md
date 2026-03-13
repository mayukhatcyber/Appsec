# Supply Chain Attack Detector

Interactive Next.js project that demonstrates how software supply chain attacks work and performs real-time heuristic scanning of pasted bash scripts and source code.

## What it includes

- Plain-language explanation of supply chain attacks
- Real-time scanner for bash, JavaScript, Python, and PowerShell
- Risk scoring with line-level evidence for suspicious patterns
- Attack-chain walkthrough and remediation recommendations

## Run locally

```bash
npm install
npm run dev
```

## Demo scenarios

- Compromised npm package
- Vendor update compromise
- Hardened internal platform

## Scanner coverage

- Remote script execution such as `curl | bash`
- Reverse shells and dynamic code execution
- Encoded payloads and obfuscation indicators
- Exfiltration, persistence, destructive deletes, and risky install hooks
# Appsec
