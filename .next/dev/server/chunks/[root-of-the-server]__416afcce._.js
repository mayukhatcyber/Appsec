module.exports = [
"[externals]/next/dist/compiled/next-server/app-route-turbo.runtime.dev.js [external] (next/dist/compiled/next-server/app-route-turbo.runtime.dev.js, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/compiled/next-server/app-route-turbo.runtime.dev.js", () => require("next/dist/compiled/next-server/app-route-turbo.runtime.dev.js"));

module.exports = mod;
}),
"[externals]/next/dist/compiled/@opentelemetry/api [external] (next/dist/compiled/@opentelemetry/api, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/compiled/@opentelemetry/api", () => require("next/dist/compiled/@opentelemetry/api"));

module.exports = mod;
}),
"[externals]/next/dist/compiled/next-server/app-page-turbo.runtime.dev.js [external] (next/dist/compiled/next-server/app-page-turbo.runtime.dev.js, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/compiled/next-server/app-page-turbo.runtime.dev.js", () => require("next/dist/compiled/next-server/app-page-turbo.runtime.dev.js"));

module.exports = mod;
}),
"[externals]/next/dist/server/app-render/work-unit-async-storage.external.js [external] (next/dist/server/app-render/work-unit-async-storage.external.js, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/server/app-render/work-unit-async-storage.external.js", () => require("next/dist/server/app-render/work-unit-async-storage.external.js"));

module.exports = mod;
}),
"[externals]/next/dist/server/app-render/work-async-storage.external.js [external] (next/dist/server/app-render/work-async-storage.external.js, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/server/app-render/work-async-storage.external.js", () => require("next/dist/server/app-render/work-async-storage.external.js"));

module.exports = mod;
}),
"[externals]/next/dist/shared/lib/no-fallback-error.external.js [external] (next/dist/shared/lib/no-fallback-error.external.js, cjs)", ((__turbopack_context__, module, exports) => {

const mod = __turbopack_context__.x("next/dist/shared/lib/no-fallback-error.external.js", () => require("next/dist/shared/lib/no-fallback-error.external.js"));

module.exports = mod;
}),
"[project]/src/lib/analyzer.js [app-route] (ecmascript)", ((__turbopack_context__) => {
"use strict";

__turbopack_context__.s([
    "analyzeSource",
    ()=>analyzeSource
]);
const ruleSet = [
    {
        id: "curl-pipe-shell",
        title: "Remote script piped into shell",
        severity: "critical",
        weight: 34,
        languages: [
            "bash",
            "shell",
            "all"
        ],
        pattern: /(curl|wget)[^\n|]*(\||>)?\s*(bash|sh)\b/i,
        description: "Downloads remote content and immediately executes it without verification.",
        remediation: "Download the file separately, validate the source and checksum, then inspect before execution."
    },
    {
        id: "destructive-delete",
        title: "Destructive delete command",
        severity: "critical",
        weight: 38,
        languages: [
            "bash",
            "shell",
            "all"
        ],
        pattern: /\brm\s+-rf\s+(\/|~\/|\$[A-Z_]+|\.{1,2}\/)/i,
        description: "Recursive force deletion can wipe critical files or user data.",
        remediation: "Require explicit paths, add safeguards, and block this command in untrusted scripts."
    },
    {
        id: "disk-wipe",
        title: "Disk overwrite behavior",
        severity: "critical",
        weight: 40,
        languages: [
            "bash",
            "shell",
            "python",
            "all"
        ],
        pattern: /\b(dd\s+if=|mkfs\.|fdisk\b|diskpart\b|format\s+[a-z]:)/i,
        description: "Looks capable of formatting disks or overwriting block devices.",
        remediation: "Disallow direct disk operations outside approved admin tooling."
    },
    {
        id: "reverse-shell",
        title: "Reverse shell pattern",
        severity: "critical",
        weight: 40,
        languages: [
            "bash",
            "shell",
            "python",
            "javascript",
            "powershell",
            "all"
        ],
        pattern: /(\/dev\/tcp\/|nc\s+-e\b|ncat\s+-e\b|bash\s+-i\b|socket\.connect\(|Invoke-PowerShellTcp|child_process\.(exec|spawn)\([^)]*\/bin\/sh)/i,
        description: "Matches common reverse shell and remote command execution techniques.",
        remediation: "Block the script and inspect the source for unauthorized remote-control behavior."
    },
    {
        id: "encoded-exec",
        title: "Encoded payload execution",
        severity: "high",
        weight: 26,
        languages: [
            "bash",
            "shell",
            "python",
            "javascript",
            "powershell",
            "all"
        ],
        pattern: /(base64\s+-d|FromBase64String|atob\(|Buffer\.from\([^)]*base64|certutil\s+-decode|decode64)/i,
        description: "Encoded content is being decoded, often used to hide payloads from casual review.",
        remediation: "Decode the content safely in isolation and review the resulting script before allowing it."
    },
    {
        id: "eval-exec",
        title: "Dynamic code execution",
        severity: "high",
        weight: 24,
        languages: [
            "javascript",
            "python",
            "powershell",
            "bash",
            "shell",
            "all"
        ],
        pattern: /\b(eval|exec|Invoke-Expression|iex)\s*\(/i,
        description: "Runtime evaluation can execute attacker-controlled strings as code.",
        remediation: "Replace dynamic execution with explicit parsing or allowlisted commands."
    },
    {
        id: "network-exfil",
        title: "Suspicious outbound exfiltration",
        severity: "high",
        weight: 24,
        languages: [
            "bash",
            "shell",
            "python",
            "javascript",
            "powershell",
            "all"
        ],
        pattern: /(curl|wget|Invoke-WebRequest|requests\.(post|get)|fetch\()[^\n]*(token|passwd|shadow|\.env|id_rsa|credential|cookie)/i,
        description: "Combines outbound network activity with keywords commonly tied to secret theft.",
        remediation: "Review what data is being sent and deny outbound transfer of credentials or system files."
    },
    {
        id: "privilege-persistence",
        title: "Persistence or privilege escalation change",
        severity: "high",
        weight: 28,
        languages: [
            "bash",
            "shell",
            "powershell",
            "all"
        ],
        pattern: /(crontab\b|systemctl\s+enable\b|schtasks\b|authorized_keys|\/etc\/sudoers|usermod\s+-aG\s+sudo|Set-ItemProperty.*Run)/i,
        description: "Attempts to persist across reboots or modify privileged access.",
        remediation: "Require admin review for startup registration or privilege-related file changes."
    },
    {
        id: "chmod-broad",
        title: "Overly broad permission change",
        severity: "medium",
        weight: 12,
        languages: [
            "bash",
            "shell",
            "all"
        ],
        pattern: /\bchmod\s+(777|666)\b/i,
        description: "World-writable permissions can create an easy persistence or tampering path.",
        remediation: "Use the minimum required permissions and avoid world-writable settings."
    },
    {
        id: "obfuscation",
        title: "Obfuscation indicator",
        severity: "medium",
        weight: 14,
        languages: [
            "javascript",
            "powershell",
            "bash",
            "shell",
            "python",
            "all"
        ],
        pattern: /(String\.fromCharCode|\\x[0-9a-fA-F]{2}|-enc\b|charCodeAt|unescape\(|gzinflate|marshal\.loads)/i,
        description: "Uses encoding or character reconstruction techniques often seen in hidden payloads.",
        remediation: "Normalize the code and inspect the deobfuscated content before trusting it."
    },
    {
        id: "supply-chain-install",
        title: "Risky install-time behavior",
        severity: "high",
        weight: 22,
        languages: [
            "javascript",
            "all"
        ],
        pattern: /(preinstall|postinstall|prepare)\s*[:=]|child_process\.(exec|spawn)\([^)]*(curl|wget|powershell|bash|sh)/i,
        description: "Install hooks can pull in or run malicious commands during dependency installation.",
        remediation: "Block unexpected install scripts and require review for package lifecycle hooks."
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
    lines.forEach((line, index)=>{
        if (rule.pattern.test(line)) {
            matches.push({
                line: index + 1,
                content: line.trim() || "(blank line)"
            });
        }
    });
    return matches;
}
function analyzeSource(code, language = "all") {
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
    const findings = ruleSet.filter((rule)=>rule.languages.includes("all") || rule.languages.includes(language) || language === "all").map((rule)=>{
        const matches = extractMatches(trimmed, rule);
        return matches.length ? {
            ...rule,
            matches
        } : null;
    }).filter(Boolean).sort((a, b)=>{
        const severityDelta = severityWeight[b.severity] - severityWeight[a.severity];
        return severityDelta !== 0 ? severityDelta : b.weight - a.weight;
    });
    const suspiciousLines = findings.reduce((sum, item)=>sum + item.matches.length, 0);
    const criticalFindings = findings.filter((item)=>item.severity === "critical").length;
    const score = Math.min(100, findings.reduce((sum, item)=>sum + item.weight, 0) + Math.min(16, suspiciousLines * 2));
    const band = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 35 ? "Moderate" : findings.length ? "Low" : "Clear";
    const summary = findings.length === 0 ? "No known malicious patterns matched. Keep in mind this is heuristic detection, not proof of safety." : `Matched ${findings.length} suspicious pattern${findings.length === 1 ? "" : "s"} across ${suspiciousLines} line${suspiciousLines === 1 ? "" : "s"}.`;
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
}),
"[project]/src/app/api/analyze/route.js [app-route] (ecmascript)", ((__turbopack_context__) => {
"use strict";

__turbopack_context__.s([
    "POST",
    ()=>POST
]);
var __TURBOPACK__imported__module__$5b$project$5d2f$src$2f$lib$2f$analyzer$2e$js__$5b$app$2d$route$5d$__$28$ecmascript$29$__ = __turbopack_context__.i("[project]/src/lib/analyzer.js [app-route] (ecmascript)");
;
async function POST(request) {
    try {
        const body = await request.json();
        const code = typeof body.code === "string" ? body.code : "";
        const language = typeof body.language === "string" ? body.language : "all";
        return Response.json({
            analysis: (0, __TURBOPACK__imported__module__$5b$project$5d2f$src$2f$lib$2f$analyzer$2e$js__$5b$app$2d$route$5d$__$28$ecmascript$29$__["analyzeSource"])(code, language)
        });
    } catch  {
        return Response.json({
            error: "Invalid request payload."
        }, {
            status: 400
        });
    }
}
}),
];

//# sourceMappingURL=%5Broot-of-the-server%5D__416afcce._.js.map