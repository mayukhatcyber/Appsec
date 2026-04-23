const ruleSet = [
  {
    id: "curl-pipe-shell",
    title: "Remote script piped into shell",
    severity: "critical",
    weight: 34,
    languages: ["bash", "shell", "all"],
    pattern: /(curl|wget)[^\n|]*(\||>)?\s*(bash|sh)\b/i,
    description:
      "Downloads remote content and immediately executes it without verification.",
    remediation:
      "Download the file separately, validate the source and checksum, then inspect before execution.",
    entityOverview:
      "This pattern executes internet content directly in a shell, bypassing normal code review.",
    attackMechanism:
      "Attackers host a payload remotely. The script pulls it and executes in a single command, which minimizes visibility.",
    riskSignals: [
      "Network fetch and execution appear in the same line.",
      "No checksum or signature validation is present.",
      "The command can run with user or CI privileges."
    ],
    cureMethodology: {
      containment: [
        "Stop execution of the script and isolate the host or CI runner.",
        "Block the destination domain/IP at firewall or proxy immediately."
      ],
      eradication: [
        "Download and inspect the remote script in an isolated environment.",
        "Remove unauthorized files, cron entries, and startup modifications created by the payload."
      ],
      hardening: [
        "Enforce policy to block `curl|bash` and `wget|sh` patterns in scripts and CI.",
        "Require signed artifacts or checksums for downloaded installers."
      ],
      validation: [
        "Re-scan the script and related pipeline files after remediation.",
        "Verify no unknown outbound requests remain in runtime logs."
      ]
    }
  },
  {
    id: "destructive-delete",
    title: "Destructive delete command",
    severity: "critical",
    weight: 38,
    languages: ["bash", "shell", "all"],
    pattern: /\brm\s+-rf\s+(\/|~\/|\$[A-Z_]+|\.{1,2}\/)/i,
    description:
      "Recursive force deletion can wipe critical files or user data.",
    remediation:
      "Require explicit paths, add safeguards, and block this command in untrusted scripts.",
    entityOverview:
      "This command can irreversibly delete large parts of a system or repository.",
    attackMechanism:
      "The attacker abuses wildcard or root-level paths with forced recursive deletion to cause data loss or service disruption.",
    riskSignals: [
      "Use of `rm -rf` against broad or root-like paths.",
      "No path allowlist or confirmation guard exists.",
      "The script can run non-interactively in automation."
    ],
    cureMethodology: {
      containment: [
        "Disable execution permissions on the script immediately.",
        "Stop CI/CD jobs that could trigger the same command."
      ],
      eradication: [
        "Restore deleted data from clean backups or snapshots.",
        "Remove malicious command blocks and verify path variables are constrained."
      ],
      hardening: [
        "Block broad delete patterns in pre-commit and CI policy checks.",
        "Use safe wrappers that require explicit allowlisted target directories."
      ],
      validation: [
        "Run dry-run checks to confirm no destructive paths are reachable.",
        "Confirm backup restore integrity and system service health."
      ]
    }
  },
  {
    id: "disk-wipe",
    title: "Disk overwrite behavior",
    severity: "critical",
    weight: 40,
    languages: ["bash", "shell", "python", "all"],
    pattern: /\b(dd\s+if=|mkfs\.|fdisk\b|diskpart\b|format\s+[a-z]:)/i,
    description:
      "Looks capable of formatting disks or overwriting block devices.",
    remediation:
      "Disallow direct disk operations outside approved admin tooling.",
    entityOverview:
      "These commands can wipe partitions, formats, and boot-critical devices.",
    attackMechanism:
      "Low-level disk utilities are invoked to overwrite device blocks or reformat volumes.",
    riskSignals: [
      "Direct write operations to block devices are present.",
      "Formatting utilities appear in non-admin automation scripts.",
      "No approval or change-control gating around disk operations."
    ],
    cureMethodology: {
      containment: [
        "Terminate active disk commands and isolate the endpoint/server.",
        "Suspend accounts or tokens that launched the operation."
      ],
      eradication: [
        "Remove unauthorized disk utilities from scripts and tasks.",
        "Rebuild compromised hosts from known-good images when integrity is uncertain."
      ],
      hardening: [
        "Restrict raw disk commands to privileged, audited maintenance tools.",
        "Apply role-based controls and approval gates for storage operations."
      ],
      validation: [
        "Validate partition tables, filesystem integrity, and boot health.",
        "Review audit logs to ensure no additional destructive runs occurred."
      ]
    }
  },
  {
    id: "reverse-shell",
    title: "Reverse shell pattern",
    severity: "critical",
    weight: 40,
    languages: ["bash", "shell", "python", "javascript", "powershell", "all"],
    pattern:
      /(\/dev\/tcp\/|nc\s+-e\b|ncat\s+-e\b|bash\s+-i\b|socket\.connect\(|Invoke-PowerShellTcp|child_process\.(exec|spawn)\([^)]*\/bin\/sh)/i,
    description:
      "Matches common reverse shell and remote command execution techniques.",
    remediation:
      "Block the script and inspect the source for unauthorized remote-control behavior.",
    entityOverview:
      "A reverse shell can give an attacker interactive control of the machine.",
    attackMechanism:
      "The code opens an outbound connection and binds local shell input/output to remote control channels.",
    riskSignals: [
      "Socket connection plus shell invocation in the same path.",
      "Use of known reverse-shell primitives (`nc -e`, `/dev/tcp`, `bash -i`).",
      "Unexpected outbound traffic to unknown infrastructure."
    ],
    cureMethodology: {
      containment: [
        "Isolate the host from the network immediately.",
        "Rotate credentials, API keys, and tokens available on the host."
      ],
      eradication: [
        "Remove reverse-shell code and related persistence entries.",
        "Run memory/process and startup artifact triage to remove backdoors."
      ],
      hardening: [
        "Restrict egress traffic by default and allowlist approved destinations.",
        "Block shell-spawning APIs in untrusted contexts through policy."
      ],
      validation: [
        "Verify no unauthorized listeners or outbound sessions persist.",
        "Re-scan repositories and automation scripts for shell-control patterns."
      ]
    }
  },
  {
    id: "encoded-exec",
    title: "Encoded payload execution",
    severity: "high",
    weight: 26,
    languages: ["bash", "shell", "python", "javascript", "powershell", "all"],
    pattern:
      /(base64\s+-d|FromBase64String|atob\(|Buffer\.from\([^)]*base64|certutil\s+-decode|decode64)/i,
    description:
      "Encoded content is being decoded, often used to hide payloads from casual review.",
    remediation:
      "Decode the content safely in isolation and review the resulting script before allowing it.",
    entityOverview:
      "Payload encoding can hide malicious logic from basic manual review.",
    attackMechanism:
      "The script decodes obfuscated text at runtime, then executes or chains it into other commands.",
    riskSignals: [
      "Base64/hex decode operations followed by execution functions.",
      "Long encoded strings with no functional documentation.",
      "Script behavior changes after runtime decoding."
    ],
    cureMethodology: {
      containment: [
        "Pause execution and capture the encoded blobs for forensic review.",
        "Prevent deployment of builds containing hidden decode-and-run logic."
      ],
      eradication: [
        "Decode payloads in an isolated sandbox and inspect behavior.",
        "Remove hidden execution chains and replace with transparent code."
      ],
      hardening: [
        "Require review approval for encoded string usage in scripts.",
        "Add static checks for decode-then-exec anti-patterns."
      ],
      validation: [
        "Confirm decoded content is benign and documented.",
        "Re-scan with obfuscation and dynamic-exec rules enabled."
      ]
    }
  },
  {
    id: "eval-exec",
    title: "Dynamic code execution",
    severity: "high",
    weight: 24,
    languages: ["javascript", "python", "powershell", "bash", "shell", "all"],
    pattern: /\b(eval|exec|Invoke-Expression|iex)\s*\(/i,
    description:
      "Runtime evaluation can execute attacker-controlled strings as code.",
    remediation:
      "Replace dynamic execution with explicit parsing or allowlisted commands.",
    entityOverview:
      "Dynamic execution enables command/code injection when input is untrusted.",
    attackMechanism:
      "User-controlled or remote data is passed into runtime interpreters that execute arbitrary instructions.",
    riskSignals: [
      "`eval`/`exec` family APIs appear near external input handling.",
      "Lack of allowlist/validation before interpreter invocation.",
      "Dynamic execution in install scripts or automation hooks."
    ],
    cureMethodology: {
      containment: [
        "Disable risky code paths and halt affected automation jobs.",
        "Audit recent executions for unexpected command traces."
      ],
      eradication: [
        "Replace dynamic execution with safe parsers or explicit command maps.",
        "Sanitize and validate all external inputs before use."
      ],
      hardening: [
        "Ban dynamic execution APIs via lint/security policy where possible.",
        "Add strict input validation and escaping utilities."
      ],
      validation: [
        "Run unit tests proving untrusted payloads cannot execute commands.",
        "Confirm scanner no longer detects dynamic execution without guardrails."
      ]
    }
  },
  {
    id: "network-exfil",
    title: "Suspicious outbound exfiltration",
    severity: "high",
    weight: 24,
    languages: ["bash", "shell", "python", "javascript", "powershell", "all"],
    pattern:
      /(curl|wget|Invoke-WebRequest|requests\.(post|get)|fetch\()[^\n]*(token|passwd|shadow|\.env|id_rsa|credential|cookie)/i,
    description:
      "Combines outbound network activity with keywords commonly tied to secret theft.",
    remediation:
      "Review what data is being sent and deny outbound transfer of credentials or system files.",
    entityOverview:
      "Potential exfiltration behavior that may transfer secrets to external systems.",
    attackMechanism:
      "Scripts collect sensitive files/values and send them through HTTP requests or shell pipelines.",
    riskSignals: [
      "Outbound request logic references credentials or key material.",
      "Use of archive/compression plus network upload sequences.",
      "Unknown external endpoints with no business justification."
    ],
    cureMethodology: {
      containment: [
        "Block destination domains and revoke exposed secrets immediately.",
        "Isolate affected systems to stop additional data transfer."
      ],
      eradication: [
        "Remove exfiltration commands and any credential harvesting logic.",
        "Rotate all potentially exposed keys, passwords, and tokens."
      ],
      hardening: [
        "Apply egress filtering and DLP controls for sensitive file patterns.",
        "Restrict runtime access to secrets with least-privilege policies."
      ],
      validation: [
        "Review outbound network logs for successful exfiltration attempts.",
        "Verify replaced credentials are active and old ones are fully disabled."
      ]
    }
  },
  {
    id: "privilege-persistence",
    title: "Persistence or privilege escalation change",
    severity: "high",
    weight: 28,
    languages: ["bash", "shell", "powershell", "all"],
    pattern:
      /(crontab\b|systemctl\s+enable\b|schtasks\b|authorized_keys|\/etc\/sudoers|usermod\s+-aG\s+sudo|Set-ItemProperty.*Run)/i,
    description:
      "Attempts to persist across reboots or modify privileged access.",
    remediation:
      "Require admin review for startup registration or privilege-related file changes.",
    entityOverview:
      "Persistence and privilege changes can keep attacker access alive after cleanup.",
    attackMechanism:
      "The script alters startup tasks, admin groups, or trusted authentication paths for long-term control.",
    riskSignals: [
      "Creation/modification of cron/system startup entries.",
      "Changes to `authorized_keys`, sudo configuration, or admin memberships.",
      "Unauthorized scheduled tasks on Windows or Linux."
    ],
    cureMethodology: {
      containment: [
        "Disable modified startup tasks/services and lock affected accounts.",
        "Disconnect compromised hosts from privileged network zones."
      ],
      eradication: [
        "Remove unauthorized scheduled tasks, keys, and privilege assignments.",
        "Rebuild trust anchors and admin access mappings from known-good baselines."
      ],
      hardening: [
        "Enforce approval and audit trails for privilege and startup changes.",
        "Alert on unauthorized modifications to persistence-sensitive paths."
      ],
      validation: [
        "Confirm startup inventory matches baseline after cleanup.",
        "Validate privileged access lists and authentication keys are clean."
      ]
    }
  },
  {
    id: "chmod-broad",
    title: "Overly broad permission change",
    severity: "medium",
    weight: 12,
    languages: ["bash", "shell", "all"],
    pattern: /\bchmod\s+(777|666)\b/i,
    description:
      "World-writable permissions can create an easy persistence or tampering path.",
    remediation:
      "Use the minimum required permissions and avoid world-writable settings.",
    entityOverview:
      "Broad permissions can let untrusted users modify executable or sensitive content.",
    attackMechanism:
      "Attackers exploit world-writable files to inject payloads or alter trusted scripts.",
    riskSignals: [
      "Use of `chmod 777` or equivalent broad modes.",
      "Permission changes on scripts, binaries, or config files.",
      "No rollback or ownership controls."
    ],
    cureMethodology: {
      containment: [
        "Revert insecure permissions on affected files/directories.",
        "Temporarily block write access from non-admin users."
      ],
      eradication: [
        "Audit and remove unauthorized file modifications made while permissions were open.",
        "Correct ownership and mode settings based on baseline."
      ],
      hardening: [
        "Use least-privilege permission templates in scripts and deployment pipelines.",
        "Add checks that fail builds when broad permissions are introduced."
      ],
      validation: [
        "Re-run file permission audit and confirm secure modes.",
        "Monitor for repeated permission drift on sensitive paths."
      ]
    }
  },
  {
    id: "obfuscation",
    title: "Obfuscation indicator",
    severity: "medium",
    weight: 14,
    languages: ["javascript", "powershell", "bash", "shell", "python", "all"],
    pattern:
      /(String\.fromCharCode|\\x[0-9a-fA-F]{2}|-enc\b|charCodeAt|unescape\(|gzinflate|marshal\.loads)/i,
    description:
      "Uses encoding or character reconstruction techniques often seen in hidden payloads.",
    remediation:
      "Normalize the code and inspect the deobfuscated content before trusting it.",
    entityOverview:
      "Obfuscated scripts intentionally reduce readability to hide true behavior.",
    attackMechanism:
      "Payloads are transformed into encoded fragments and reconstructed at runtime.",
    riskSignals: [
      "Large encoded/escaped blobs with little business context.",
      "String reconstruction utilities chained to execution paths.",
      "Unexpected compression/decompression logic in simple scripts."
    ],
    cureMethodology: {
      containment: [
        "Stop deployment of obfuscated scripts until reviewed.",
        "Collect original and deobfuscated variants for security review."
      ],
      eradication: [
        "Replace obfuscated logic with transparent, reviewed source code.",
        "Remove hidden runtime decode/decompress sequences."
      ],
      hardening: [
        "Require readable source standards for production scripts.",
        "Add code-review checks for obfuscation indicators."
      ],
      validation: [
        "Confirm final source is auditable and behaviorally equivalent.",
        "Re-scan to ensure obfuscation signatures are cleared."
      ]
    }
  },
  {
    id: "supply-chain-install",
    title: "Risky install-time behavior",
    severity: "high",
    weight: 22,
    languages: ["javascript", "all"],
    pattern:
      /(preinstall|postinstall|prepare)\s*[:=]|child_process\.(exec|spawn)\([^)]*(curl|wget|powershell|bash|sh)/i,
    description:
      "Install hooks can pull in or run malicious commands during dependency installation.",
    remediation:
      "Block unexpected install scripts and require review for package lifecycle hooks.",
    entityOverview:
      "Supply-chain abuse often hides in package lifecycle scripts triggered during install.",
    attackMechanism:
      "Compromised dependencies execute scripts in `preinstall/postinstall/prepare` to run attacker commands in developer or CI environments.",
    riskSignals: [
      "Lifecycle hooks invoke shell/network commands.",
      "Unexpected child process execution inside package scripts.",
      "Dependency updates introducing new install-time scripts."
    ],
    cureMethodology: {
      containment: [
        "Pin known-safe package versions and block suspicious releases immediately.",
        "Disable auto-install in affected CI jobs until review is complete."
      ],
      eradication: [
        "Remove malicious lifecycle scripts and clean affected node_modules caches.",
        "Validate transitive dependencies and maintainer trust changes."
      ],
      hardening: [
        "Enforce dependency allowlists, lockfile integrity, and script review policy.",
        "Generate and validate SBOM/provenance metadata in CI."
      ],
      validation: [
        "Rebuild from clean lockfile and verify no unexpected install hooks remain.",
        "Confirm pipeline behavior against previous trusted baseline."
      ]
    }
  }
];

const severityWeight = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

function extractMatches(code, rule) {
  const lines = code.split("\n");
  const matches = [];

  lines.forEach((line, index) => {
    if (rule.pattern.test(line)) {
      matches.push({
        line: index + 1,
        content: line.trim() || "(blank line)"
      });
    }
  });

  return matches;
}

function buildFinding(rule, matches) {
  return {
    id: rule.id,
    title: rule.title,
    severity: rule.severity,
    weight: rule.weight,
    description: rule.description,
    remediation: rule.remediation,
    entityOverview: rule.entityOverview,
    attackMechanism: rule.attackMechanism,
    riskSignals: rule.riskSignals,
    cureMethodology: rule.cureMethodology,
    matches
  };
}

export function analyzeSource(code, language = "all") {
  const trimmed = code.trim();

  if (!trimmed) {
    return {
      score: 0,
      band: "Clear",
      summary: "Paste code or a bash script to start analysis.",
      findings: [],
      metrics: {
        lines: 0,
        suspiciousLines: 0,
        criticalFindings: 0
      }
    };
  }

  const findings = ruleSet
    .filter(
      (rule) =>
        rule.languages.includes("all") ||
        rule.languages.includes(language) ||
        language === "all"
    )
    .map((rule) => {
      const matches = extractMatches(trimmed, rule);
      return matches.length ? buildFinding(rule, matches) : null;
    })
    .filter(Boolean)
    .sort((a, b) => {
      const severityDelta =
        severityWeight[b.severity] - severityWeight[a.severity];
      return severityDelta !== 0 ? severityDelta : b.weight - a.weight;
    });

  const suspiciousLines = findings.reduce(
    (sum, item) => sum + item.matches.length,
    0
  );
  const criticalFindings = findings.filter(
    (item) => item.severity === "critical"
  ).length;

  const score = Math.min(
    100,
    findings.reduce((sum, item) => sum + item.weight, 0) +
      Math.min(16, suspiciousLines * 2)
  );

  const band =
    score >= 85
      ? "Critical"
      : score >= 65
        ? "High"
        : score >= 35
          ? "Moderate"
          : findings.length
            ? "Low"
            : "Clear";

  const summary =
    findings.length === 0
      ? "No known malicious patterns matched. Keep in mind this is heuristic detection, not proof of safety."
      : `Matched ${findings.length} suspicious pattern${
          findings.length === 1 ? "" : "s"
        } across ${suspiciousLines} line${
          suspiciousLines === 1 ? "" : "s"
        }.`;

  return {
    score,
    band,
    summary,
    findings,
    metrics: {
      lines: trimmed.split("\n").length,
      suspiciousLines,
      criticalFindings
    }
  };
}
