import { mkdtemp, readdir, readFile, rm, stat } from "fs/promises";
import { tmpdir } from "os";
import { basename, extname, join } from "path";
import { spawn } from "child_process";
import { analyzeSource } from "../../../lib/analyzer";

export const runtime = "nodejs";

const textExtensions = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".json",
  ".py",
  ".ps1",
  ".psm1",
  ".cmd",
  ".bat",
  ".yml",
  ".yaml",
  ".toml",
  ".env",
  ".ini",
  ".conf",
  ".txt",
  ".md"
]);

const skipDirs = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".turbo",
  ".cache",
  "coverage"
]);

const maxFiles = 1200;
const maxFileSizeBytes = 900000;

function inferLanguageFromName(name) {
  const lowerName = name.toLowerCase();

  if (
    lowerName.endsWith(".sh") ||
    lowerName.endsWith(".bash") ||
    lowerName.endsWith(".zsh") ||
    lowerName.endsWith(".cmd") ||
    lowerName.endsWith(".bat")
  ) {
    return "bash";
  }

  if (
    lowerName.endsWith(".js") ||
    lowerName.endsWith(".mjs") ||
    lowerName.endsWith(".cjs") ||
    lowerName.endsWith(".ts") ||
    lowerName.endsWith(".tsx") ||
    lowerName.endsWith("package.json")
  ) {
    return "javascript";
  }

  if (lowerName.endsWith(".py")) {
    return "python";
  }

  if (lowerName.endsWith(".ps1") || lowerName.endsWith(".psm1")) {
    return "powershell";
  }

  return "all";
}

function scoreToBand(score) {
  if (score >= 85) return "Critical";
  if (score >= 65) return "High";
  if (score >= 35) return "Moderate";
  if (score > 0) return "Low";
  return "Clear";
}

function evaluateCiGate(report, policy) {
  const blockOnCritical = Boolean(policy?.blockOnCritical ?? true);
  const maxAverageScore = Number(policy?.maxAverageScore ?? 70);
  const maxCriticalFiles = Number(policy?.maxCriticalFiles ?? 0);

  const reasons = [];
  if (blockOnCritical && report.criticalFileCount > 0) {
    reasons.push("Critical findings detected while block-on-critical is enabled.");
  }
  if (report.averageScore > maxAverageScore) {
    reasons.push(
      `Average risk score ${report.averageScore} exceeds threshold ${maxAverageScore}.`
    );
  }
  if (report.criticalFileCount > maxCriticalFiles) {
    reasons.push(
      `Critical files ${report.criticalFileCount} exceed allowed maximum ${maxCriticalFiles}.`
    );
  }

  return {
    status: reasons.length ? "fail" : "pass",
    reasons,
    checkedAt: new Date().toISOString()
  };
}

async function runCommand(command, args, cwd) {
  await new Promise((resolve, reject) => {
    const proc = spawn(command, args, { cwd });
    let stderr = "";

    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });

    proc.on("close", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(stderr || "Command failed."));
      }
    });
  });
}

async function collectFiles(baseDir) {
  const files = [];
  const stack = [baseDir];

  while (stack.length && files.length < maxFiles) {
    const current = stack.pop();
    const entries = await readdir(current, { withFileTypes: true });

    for (const entry of entries) {
      if (entry.name.startsWith(".") && entry.name !== ".env") {
        continue;
      }

      const fullPath = join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) {
          stack.push(fullPath);
        }
        continue;
      }

      if (entry.isFile()) {
        files.push(fullPath);
        if (files.length >= maxFiles) {
          break;
        }
      }
    }
  }

  return files;
}

export async function POST(request) {
  let tempPath = "";

  try {
    const body = await request.json();
    const repoUrl = String(body.repoUrl || "").trim();
    const branch = String(body.branch || "main").trim();
    const policy = body.policy || {};

    if (!repoUrl.startsWith("https://") && !repoUrl.startsWith("http://")) {
      return Response.json(
        { error: "Provide a valid http(s) repository URL." },
        { status: 400 }
      );
    }

    tempPath = await mkdtemp(join(tmpdir(), "appsed-repo-"));
    const cloneTarget = join(tempPath, "repo");
    await runCommand(
      "git",
      ["clone", "--depth", "1", "--branch", branch, repoUrl, cloneTarget],
      tempPath
    );

    const allFiles = await collectFiles(cloneTarget);

    let scannedFiles = 0;
    let skippedFiles = 0;
    let suspiciousFileCount = 0;
    let criticalFileCount = 0;
    let totalFindings = 0;
    let suspiciousLines = 0;
    let aggregateScore = 0;
    const fileReports = [];
    const cureSet = new Set();

    for (const filePath of allFiles) {
      const extension = extname(filePath).toLowerCase();
      const fileName = basename(filePath).toLowerCase();
      if (!textExtensions.has(extension) && fileName !== "package.json") {
        skippedFiles += 1;
        continue;
      }

      const fileStat = await stat(filePath);
      if (fileStat.size > maxFileSizeBytes) {
        skippedFiles += 1;
        continue;
      }

      const rawContent = await readFile(filePath, "utf8");
      if (!rawContent.trim() || rawContent.includes("\u0000")) {
        skippedFiles += 1;
        continue;
      }

      scannedFiles += 1;
      const languageGuess = inferLanguageFromName(filePath);
      const fileAnalysis = analyzeSource(rawContent, languageGuess);
      if (!fileAnalysis.findings.length) {
        continue;
      }

      suspiciousFileCount += 1;
      totalFindings += fileAnalysis.findings.length;
      suspiciousLines += fileAnalysis.metrics.suspiciousLines;
      criticalFileCount += fileAnalysis.metrics.criticalFindings > 0 ? 1 : 0;
      aggregateScore += fileAnalysis.score;
      fileAnalysis.findings.forEach((finding) => cureSet.add(finding.remediation));

      const relativePath = filePath.slice(cloneTarget.length + 1);
      fileReports.push({
        path: relativePath,
        language: languageGuess,
        score: fileAnalysis.score,
        band: fileAnalysis.band,
        summary: fileAnalysis.summary,
        findings: fileAnalysis.findings,
        topSeverity:
          fileAnalysis.findings[0]?.severity ||
          scoreToBand(fileAnalysis.score).toLowerCase()
      });
    }

    fileReports.sort((a, b) => b.score - a.score);

    const averageScore = suspiciousFileCount
      ? Math.round(aggregateScore / suspiciousFileCount)
      : 0;
    const report = {
      folderName: basename(repoUrl).replace(/\.git$/i, "") || "repository",
      repoUrl,
      branch,
      totalFiles: allFiles.length,
      scannedFiles,
      skippedFiles,
      suspiciousFileCount,
      criticalFileCount,
      totalFindings,
      suspiciousLines,
      averageScore,
      topRiskFile: fileReports[0]?.path || "None",
      curePlaybook: Array.from(cureSet),
      files: fileReports,
      generatedAt: new Date().toISOString()
    };

    const ciGate = evaluateCiGate(report, policy);

    return Response.json({
      report,
      ciGate
    });
  } catch (error) {
    return Response.json(
      {
        error:
          error.message ||
          "Unable to scan repository. Check URL/branch and try again."
      },
      { status: 400 }
    );
  } finally {
    if (tempPath) {
      await rm(tempPath, { recursive: true, force: true });
    }
  }
}
