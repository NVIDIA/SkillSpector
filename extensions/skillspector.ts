import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { redact } from "../.opencode/tools/skillspector_scan_lib.ts";
import { StringEnum } from "@earendil-works/pi-ai";
import { Type, type Static } from "typebox";
import { existsSync, lstatSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep, win32 } from "node:path";
import { fileURLToPath } from "node:url";

const scanSchema = Type.Object({
  target: Type.String({ description: "Path, URL, zip, Git repo, or SKILL.md to scan. External paths and remote targets require user confirmation." }),
  format: Type.Optional(
    StringEnum(["terminal", "json", "markdown", "sarif"] as const, {
      description: "SkillSpector output format. Defaults to terminal.",
    }),
  ),
  output: Type.Optional(Type.String({ description: "Optional report output path within the current workspace." })),
  noLlm: Type.Optional(Type.Boolean({ description: "Skip LLM analysis. Defaults to true." })),
  provider: Type.Optional(
    StringEnum(["openai", "anthropic", "anthropic_proxy", "nv_build", "nv_inference", "gemini"] as const, {
      description: "Optional SkillSpector LLM provider when noLlm is false.",
    }),
  ),
  model: Type.Optional(Type.String({ description: "Optional model override." })),
  yaraRulesDir: Type.Optional(Type.String({ description: "Optional extra YARA rules directory. External paths require user confirmation." })),
  verbose: Type.Optional(Type.Boolean({ description: "Show detailed progress." })),
});

type SkillSpectorScanParams = Static<typeof scanSchema>;

function redactSecrets(value: string): string {
  return redact(value, process.env, ["MINIMAX_API_KEY"])
    .replace(/(sk-ant-[A-Za-z0-9_-]{12,})/g, "[REDACTED_ANTHROPIC_KEY]")
    .replace(/(sk-[A-Za-z0-9_-]{20,})/g, "[REDACTED_OPENAI_KEY]")
    // Start only at a word boundary; retrying at every character is quadratic.
    .replace(/\b([A-Za-z0-9_]*(?:API_KEY|TOKEN)[=:]\s*)[^\s]+/gi, "$1[REDACTED]");
}

function truncateText(value: string, maxChars = 12000): { text: string; truncated: boolean } {
  if (value.length <= maxChars) return { text: value, truncated: false };
  return {
    text: `${value.slice(0, maxChars)}\n\n[truncated ${value.length - maxChars} chars]`,
    truncated: true,
  };
}

function packageRoot(): string {
  return resolve(dirname(fileURLToPath(import.meta.url)), "..");
}

function findSkillSpectorBin(): string {
  const bundledBin = process.platform === "win32" ? ".venv/Scripts/skillspector.exe" : ".venv/bin/skillspector";
  const bin = process.env.SKILLSPECTOR_BIN ?? resolve(packageRoot(), bundledBin);
  // A configured Windows executable can itself be a network path. Defer its
  // existence check until scan inputs are approved; the probe accepts local paths only.
  if (!isAbsolute(bin) || (!(process.platform === "win32" && process.env.SKILLSPECTOR_BIN) && !existsSync(bin))) {
    throw new Error("Install SkillSpector in the extension's .venv or set SKILLSPECTOR_BIN to an absolute executable path.");
  }
  return bin;
}

function isWithin(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function localWindowsExecutable(path: string): boolean {
  if (!/^[a-z]:\\/i.test(path) || win32.normalize(path) !== path || !/\.exe$/i.test(path)) return false;
  return path.slice(3).split("\\").every(part => part.length > 0 &&
    !/[<>:"|?*\x00-\x1f]|[. ]$/.test(part) &&
    !/^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³])(?:[. ].*)?$/i.test(part));
}

function windowsPathInterpreter(bin: string): string | undefined {
  if (process.platform !== "win32") return undefined;
  const root = packageRoot();
  const bundled = join(root, ".venv", "Scripts", "python.exe");
  if (!process.env.SKILLSPECTOR_BIN || existsSync(bundled)) return bundled;
  if (!localWindowsExecutable(bin.replaceAll("/", "\\"))) return undefined;

  // Ask only the operator-selected CLI, from the installation directory. The
  // query contains no scan inputs; the CLI certifies its own local interpreter.
  const env: NodeJS.ProcessEnv = { PATH: "", PYTHONSAFEPATH: "1" };
  for (const name of ["SystemRoot", "SystemDrive", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"]) {
    if (process.env[name]) env[name] = process.env[name];
  }
  const result = spawnSync(bin, ["--pi-path-interpreter"], {
    cwd: root, env,
    encoding: "utf8", windowsHide: true, timeout: 3000, maxBuffer: 65536,
  });
  if (result.status !== 0 || result.error) return undefined;
  try {
    const reply: unknown = JSON.parse(result.stdout);
    if (Array.isArray(reply) && reply.length === 2 && reply[0] === "skillspector.pi.python.v1" &&
        typeof reply[1] === "string" && localWindowsExecutable(reply[1]) &&
        /^python(?:[0-9]+(?:\.[0-9]+)*t?)?\.exe$/i.test(win32.basename(reply[1]))) return reply[1];
  } catch { /* Older wrappers may emit ordinary CLI output. */ }
  return undefined;
}

const windowsInspectorHint = "Update the configured SkillSpector CLI or install the extension virtual environment.";

function inspectWindowsPath(python: string | undefined, path: string, directoryIdentity = false): string {
  if (!python) return "unknown";
  const root = packageRoot();
  const result = spawnSync(python, [
    "-I", "-S", join(root, "src", "skillspector", "windows_path.py"), path, ...(directoryIdentity ? ["--directory-id"] : []),
  ], { cwd: root, encoding: "utf8", windowsHide: true, timeout: 3000, maxBuffer: 1024 });
  return result.status === 0 ? result.stdout.trim() : "unknown";
}

function rejectWindowsDevicePath(value: string): void {
  if (process.platform !== "win32") return;
  const normalized = value.replaceAll("/", "\\");
  if (/^(?:\\\\[?.]\\|\\\?\?\\)/.test(normalized) ||
      normalized.replace(/^[a-z]:/i, "").split("\\").some(part =>
        part.includes(":") || /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³])(?:[. ].*)?$/i.test(part)
      )) {
    throw new Error("Windows device paths and alternate data streams are not supported scan paths.");
  }
}

function quoteConsentValue(value: string): string {
  return JSON.stringify(value).replace(/\p{Bidi_Control}/gu, (control) =>
    "\\u" + control.charCodeAt(0).toString(16).padStart(4, "0"));
}

async function approveScanInputs(
  params: SkillSpectorScanParams,
  ctx: ExtensionContext,
  python: string | undefined,
  signal?: AbortSignal,
): Promise<SkillSpectorScanParams> {
  signal?.throwIfAborted();
  const cwd = resolve(ctx.cwd);
  const windows = process.platform === "win32";
  const workspaceKind = windows ? inspectWindowsPath(python, cwd) : undefined;
  let workspace = windows ? cwd : realpathSync(cwd);
  const prepared = { ...params };
  const localPaths: Array<{ field: "target" | "yaraRulesDir"; input: string; resolved?: string; checkedLocally?: boolean }> = [];
  const requests: string[] = [];
  if (windows && workspaceKind !== "directory") requests.push(`Resolve session workspace: ${quoteConsentValue(cwd)}`);
  const readRequest = (field: string, path: string) =>
    `Read external ${field === "target" ? "scan target" : "YARA rules"}: ${quoteConsentValue(path)}`;
  async function approve(requests: string[]): Promise<void> {
    if (!requests.length) return;
    signal?.throwIfAborted();
    if (!ctx.hasUI) {
      const hint = windows && !python ? ` Local Windows paths could not be verified. ${windowsInspectorHint}` : "";
      throw new Error(`External scan inputs require user confirmation in an interactive or RPC session.${hint}`);
    }
    const approved = await ctx.ui.confirm(
      "Allow SkillSpector external access?",
      `${requests.join("\n")}\n\nScanned content and matching rule text can appear in the agent conversation.`,
      { signal },
    );
    signal?.throwIfAborted();
    if (!approved) throw new Error("SkillSpector external access was not approved.");
  }
  for (const field of ["target", "yaraRulesDir"] as const) {
    const value = params[field]?.trim();
    if (field === "yaraRulesDir" && !value) {
      prepared[field] = undefined;
      continue;
    }
    if (!value) throw new Error("A scan target is required.");
    // Match the CLI's remote forms. A local owner/repo path is not a URL.
    const remote = !isAbsolute(value) && (value.startsWith("https://") || (value.startsWith("git@") && value.endsWith(".git")));
    if (remote) {
      if (field !== "target") throw new Error("YARA rules must be a local directory.");
      prepared[field] = value;
      requests.push(`Fetch remote scan target: ${quoteConsentValue(value)}`);
    } else {
      rejectWindowsDevicePath(value);
      const input = resolve(cwd, value);
      const local = isWithin(cwd, input);
      const kind = windows && local ? inspectWindowsPath(python, input) : undefined;
      if (kind === "missing") throw new Error(`Could not resolve ${field === "target" ? "scan target" : "YARA rules directory"}.`);
      // Ask before resolving external paths, which can probe the host or access
      // a Windows network share even when the file is never opened.
      if (!local || (windows && kind !== "file" && kind !== "directory")) {
        localPaths.push({ field, input });
        requests.push(readRequest(field, input));
      } else {
        let resolved: string;
        try {
          resolved = windows ? input : realpathSync(input);
        } catch {
          throw new Error(`Could not resolve ${field === "target" ? "scan target" : "YARA rules directory"}. Check that it exists and is accessible.`);
        }
        localPaths.push({ field, input, resolved, checkedLocally: true });
        if (!isWithin(workspace, resolved)) requests.push(readRequest(field, resolved));
      }
    }
  }
  await approve(requests);
  if (windows && workspaceKind !== "directory") workspace = realpathSync(cwd);
  const aliasRequests: string[] = [];
  for (const path of localPaths) {
    const approvedLexicalPath = path.resolved === undefined;
    try {
      path.resolved ??= realpathSync(path.input);
    } catch {
      throw new Error(`Could not resolve ${path.field === "target" ? "scan target" : "YARA rules directory"}. Check that it exists and is accessible.`);
    }
    if (approvedLexicalPath && !isWithin(workspace, path.resolved) && path.resolved !== path.input) {
      aliasRequests.push(readRequest(path.field, path.resolved));
    }
    // Resolve only the workspace prefix; keep child symlinks for the CLI's
    // no-symlink input checks. YARA directories are canonicalised by the CLI too.
    prepared[path.field] = path.field === "target"
      ? isWithin(resolve(ctx.cwd), path.input)
        ? join(workspace, relative(resolve(ctx.cwd), path.input))
        : path.input
      : path.resolved;
  }
  await approve(aliasRequests);
  signal?.throwIfAborted();
  const workspaceChanged = windows && workspaceKind === "directory"
    ? inspectWindowsPath(python, cwd) !== "directory" : realpathSync(cwd) !== workspace;
  if (workspaceChanged || localPaths.some(({ input, resolved, checkedLocally }) =>
    windows && checkedLocally ? !["file", "directory"].includes(inspectWindowsPath(python, input)) : realpathSync(input) !== resolved
  )) {
    throw new Error("Scan input path changed while awaiting confirmation.");
  }
  return prepared;
}

function reportOutput(cwd: string, python: string | undefined, value?: string) {
  if (!value) return undefined;
  rejectWindowsDevicePath(value);
  const output = resolve(cwd, value);
  if (output === resolve(cwd) || !isWithin(resolve(cwd), output)) {
    throw new Error("Report output must be a file within the current workspace.");
  }
  if (process.platform === "win32") {
    if (!python) throw new Error(`Report output requires a verified directory within the current workspace. ${windowsInspectorHint}`);
    const identity = /^directory:([0-9]+):([0-9]+)$/.exec(inspectWindowsPath(python, dirname(output), true));
    if (!identity) {
      throw new Error("Report output parent must be an ordinary directory within the current workspace.");
    }
    if (!["file", "missing"].includes(inspectWindowsPath(python, output))) {
      throw new Error("Report output must be a regular file, not a symlink or directory.");
    }
    return { path: output, device: BigInt(identity[1]), inode: BigInt(identity[2]) };
  }
  const parent = realpathSync(dirname(output));
  if (!isWithin(realpathSync(cwd), parent)) {
    throw new Error("Report output must be a file within the current workspace.");
  }
  const directory = lstatSync(parent, { bigint: true });
  if (!directory.isDirectory()) {
    throw new Error("Report output parent must be a directory.");
  }
  const destination = join(parent, basename(output));
  const existing = lstatSync(destination, { throwIfNoEntry: false });
  if (existing && !existing.isFile()) {
    throw new Error("Report output must be a regular file, not a symlink or directory.");
  }
  // Node reports bigint stats as signed 64-bit values; Python reports them
  // unsigned. Pass the unsigned form so the CLI compares the same identity.
  return {
    path: destination,
    device: BigInt.asUintN(64, directory.dev),
    inode: BigInt.asUintN(64, directory.ino),
  };
}

function buildScanArgs(params: SkillSpectorScanParams, output?: string): string[] {
  // The CLI would parse a dash-led target as one of its own options.
  if (params.target.startsWith("-")) {
    throw new Error(`Scan target must not start with "-": ${params.target} (write ./${params.target} for a path)`);
  }
  const args = ["scan", params.target];
  args.push("--format", params.format ?? "terminal");

  const noLlm = params.noLlm ?? true;
  if (noLlm) args.push("--no-llm");

  if (output) args.push("--output", output);

  if (params.yaraRulesDir) args.push("--yara-rules-dir", params.yaraRulesDir);

  if (params.verbose) args.push("--verbose");
  return args;
}

export default function (pi: ExtensionAPI) {
  pi.registerTool({
    name: "skillspector_scan",
    label: "SkillSpector Scan",
    description: "Scan agent skills, directories, zip files, URLs, or Git repos for security risks using the local SkillSpector CLI.",
    promptSnippet: "Scan agent skills for security risks with local SkillSpector CLI.",
    promptGuidelines: [
      "Use skillspector_scan before installing or trusting third-party agent skills.",
      "skillspector_scan defaults to noLlm=true; set noLlm=false only when user wants provider-backed semantic analysis.",
    ],
    parameters: scanSchema,
    async execute(_toolCallId, params, signal, onUpdate, ctx) {
      const bin = findSkillSpectorBin();
      const python = windowsPathInterpreter(bin);
      const output = reportOutput(ctx.cwd, python, params.output);
      const outputPath = output?.path;
      const prepared = await approveScanInputs(params, ctx, python, signal);
      if (process.platform === "win32" && process.env.SKILLSPECTOR_BIN && !existsSync(bin)) {
        throw new Error("The configured SkillSpector executable does not exist.");
      }
      const reportDir = outputPath ? mkdtempSync(join(tmpdir(), "skillspector-report-")) : undefined;
      const reportPath = reportDir ? join(reportDir, "report") : undefined;
      try {
        const args = buildScanArgs(prepared, reportPath);
        const env: Record<string, string> = {};

        if (params.provider) env.SKILLSPECTOR_PROVIDER = params.provider;
        if (params.model) env.SKILLSPECTOR_MODEL = params.model;

        onUpdate?.({ content: [{ type: "text", text: redactSecrets(`Running ${bin} ${args.slice(0, 2).join(" ")} ...`) }] });

        const result = await pi.exec(bin, args, {
          cwd: ctx.cwd,
          env,
          signal,
          // Match the CLI's 600s workflow budget plus startup/report headroom.
          timeout: (params.noLlm ?? true) ? 120000 : 630000,
        }).catch((error: unknown) => {
          signal?.throwIfAborted();
          const message = error instanceof Error ? error.message : String(error);
          throw new Error(truncateText(redactSecrets(message), 6000).text);
        });

        const stdout = truncateText(redactSecrets(result.stdout ?? ""));
        const stderr = truncateText(redactSecrets(result.stderr ?? ""), 6000);

        // Exit 2 can follow a diagnostic report; failures before reporting produce no file.
        const failureReport = result.code === 2 && reportPath
          ? lstatSync(reportPath, { throwIfNoEntry: false }) : undefined;
        const hasFailureReport = failureReport?.isFile() && failureReport.size > 0;
        if ((result.code === 0 || result.code === 1 || hasFailureReport) && output && reportPath) {
          const current = reportOutput(ctx.cwd, python, params.output);
          if (!current || current.path !== output.path || current.device !== output.device || current.inode !== output.inode) {
            throw new Error("Report output directory changed during the scan.");
          }
          // Bind final publication to the approved directory in the CLI's
          // descriptor-relative writer, even if a local process swaps the path.
          const publication = await pi.exec(
            bin,
            ["publish-report", reportPath, output.path, String(output.device), String(output.inode)],
            { cwd: ctx.cwd, signal, timeout: 120000 },
          );
          if (publication.code !== 0) {
            const error = truncateText(redactSecrets(publication.stderr ?? ""), 6000);
            const hint = /No such command ['"]?publish-report/.test(publication.stderr ?? "")
              ? "\nThis SkillSpector CLI cannot publish Pi reports; update SkillSpector."
              : "";
            throw new Error(`SkillSpector could not publish the report.${hint}\n${error.text}`);
          }
        }
        if (result.code !== 0) {
          throw new Error(`SkillSpector failed with exit code ${result.code}.\n${stderr.text}`);
        }
        const lines = [
          `SkillSpector scan complete: ${redactSecrets(params.target)}`,
          `format: ${params.format ?? "terminal"}`,
          `noLlm: ${params.noLlm ?? true}`,
        ];
        if (outputPath) lines.push(`output: ${redactSecrets(outputPath)}`);
        if (stdout.truncated) lines.push("stdout truncated: true");
        if (stderr.text.trim()) lines.push(`stderr:\n${stderr.text}`);
        if (stdout.text.trim()) lines.push(`stdout:\n${stdout.text}`);

        return {
          content: [{ type: "text", text: lines.join("\n") }],
          details: {
            code: result.code,
            command: redactSecrets(bin),
            args: args.map(redactSecrets),
            outputPath: outputPath && redactSecrets(outputPath),
            stdoutTruncated: stdout.truncated,
            stderrTruncated: stderr.truncated,
          },
        };
      } finally {
        if (reportDir) rmSync(reportDir, { recursive: true, force: true });
      }
    },
  });
}
