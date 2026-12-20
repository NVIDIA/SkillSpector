// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Run with Node >= 22.18: node --test tests/unit/test_pi_extension.mjs
// The CLI and schema-only peer dependencies are mocked; no subprocess is started.
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import fs from "node:fs";
import childProcess from "node:child_process";
import { registerHooks, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { pathToFileURL } from "node:url";

registerHooks({
  resolve(specifier, context, nextResolve) {
    const stub = specifier === "@earendil-works/pi-ai"
      ? "export const StringEnum = () => ({});"
      : specifier === "typebox"
        ? "export const Type = {Object: x => x, Optional: x => x, String: () => ({}), Boolean: () => ({})};"
        : undefined;
    return stub
      ? { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true }
      : nextResolve(specifier, context);
  },
});

async function setup(t, exec, confirm = async () => false, publish) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "skillspector-pi-test-")));
  const workspace = join(root, "workspace");
  const install = join(root, "install");
  const bin = join(install, process.platform === "win32" ? ".venv/Scripts/skillspector.exe" : ".venv/bin/skillspector");
  const source = process.env.SKILLSPECTOR_EXTENSION_SOURCE
    ?? new URL("../../extensions/skillspector.ts", import.meta.url);
  mkdirSync(workspace);
  writeFileSync(join(workspace, "SKILL.md"), "---\nname: synthetic-skill\ndescription: Local permission test\n---\nA benign skill.");
  mkdirSync(join(install, "extensions"), { recursive: true });
  mkdirSync(dirname(bin), { recursive: true });
  writeFileSync(bin, "unused mocked executable");
  writeFileSync(join(install, "package.json"), '{"type":"module"}');
  copyFileSync(source, join(install, "extensions/skillspector.ts"));
  mkdirSync(join(install, "src/skillspector"), { recursive: true });
  copyFileSync(new URL("../../src/skillspector/windows_path.py", import.meta.url), join(install, "src/skillspector/windows_path.py"));
  if (process.platform === "win32") {
    childProcess.execFileSync("python", ["-m", "venv", "--without-pip", join(install, ".venv")]);
  }
  mkdirSync(join(install, ".opencode/tools"), { recursive: true });
  copyFileSync(new URL("../../.opencode/tools/skillspector_scan_lib.ts", import.meta.url), join(install, ".opencode/tools/skillspector_scan_lib.ts"));
  const originalBin = process.env.SKILLSPECTOR_BIN;
  delete process.env.SKILLSPECTOR_BIN;
  t.after(() => {
    if (originalBin === undefined) delete process.env.SKILLSPECTOR_BIN;
    else process.env.SKILLSPECTOR_BIN = originalBin;
    rmSync(root, { recursive: true, force: true });
  });
  const { default: register } = await import(pathToFileURL(join(install, "extensions/skillspector.ts")));
  let tool;
  const calls = [];
  const publications = [];
  const prompts = [];
  register({
    registerTool(registered) { tool = registered; },
    async exec(command, args, options) {
      if (args[0] === "publish-report") {
        const [, source, destination, device, inode] = args;
        publications.push({ command, source, destination, device, inode, options });
        if (publish) return publish({ source, destination });
        const staged = `${destination}.test-stage`;
        copyFileSync(source, staged);
        chmodSync(staged, 0o600);
        renameSync(staged, destination);
        return { code: 0, stdout: "", stderr: "" };
      }
      const outputIndex = args.indexOf("--output");
      const output = outputIndex < 0 ? undefined : resolve(options.cwd, args[outputIndex + 1]);
      calls.push({ command, args, options, output });
      if (output) writeFileSync(output, "new report");
      return exec?.({ command, args, options, output, root, workspace })
        ?? { code: 0, stdout: "complete", stderr: "" };
    },
  });
  return {
    root, workspace, bin, calls, prompts, publications,
    scan: (params = {}, context = {}, signal) => tool.execute("scan", { target: "./SKILL.md", ...params }, signal, undefined, {
      cwd: workspace,
      hasUI: true,
      ui: { async confirm(title, message, options) {
        prompts.push({ title, message });
        return new Promise((resolve, reject) => {
          const signal = options?.signal;
          const abort = () => reject(signal.reason);
          if (signal?.aborted) return abort();
          signal?.addEventListener("abort", abort, { once: true });
          Promise.resolve(confirm({ root, workspace })).then(resolve, reject).finally(() => signal?.removeEventListener("abort", abort));
        });
      } },
      ...context,
    }),
  };
}

test("uses installed absolute executable and preserves scan arguments without output", async (t) => {
  const ctx = await setup(t);
  await ctx.scan({ provider: "anthropic", model: "synthetic-model", verbose: true });
  assert.equal(ctx.calls[0].command, ctx.bin);
  assert.deepEqual(ctx.calls[0].args, ["scan", join(ctx.workspace, "SKILL.md"), "--format", "terminal", "--no-llm", "--verbose"]);
  assert.deepEqual(ctx.calls[0].options.env, { SKILLSPECTOR_PROVIDER: "anthropic", SKILLSPECTOR_MODEL: "synthetic-model" });
  assert.equal(ctx.calls[0].options.cwd, ctx.workspace);
});

test("applies platform consent to a symlinked workspace without resolving target symlinks below it", async (t) => {
  const ctx = await setup(t);
  const alias = join(ctx.root, "workspace-alias");
  symlinkSync(ctx.workspace, alias, "junction");
  if (process.platform === "win32") {
    await assert.rejects(ctx.scan({}, { cwd: alias, hasUI: false }), /require user confirmation/);
    assert.equal(ctx.calls.length, 0);
    return;
  }
  symlinkSync(join(ctx.workspace, "SKILL.md"), join(ctx.workspace, "linked.md"));
  for (const [target, expected] of [
    ["./SKILL.md", join(ctx.workspace, "SKILL.md")],
    [".", ctx.workspace],
    [join(alias, "SKILL.md"), join(ctx.workspace, "SKILL.md")],
    ["linked.md", join(ctx.workspace, "linked.md")],
  ]) {
    await ctx.scan({ target }, { cwd: alias, hasUI: false });
    assert.equal(ctx.calls.at(-1).args[1], expected);
  }
  assert.equal(ctx.prompts.length, 0);
});

test("redacts long scanner output without retrying every word character", { timeout: 5000 }, async (t) => {
  const ctx = await setup(t, () => ({
    code: 0,
    stdout: "A".repeat(100_000),
    stderr: "B".repeat(100_000),
  }));
  const started = performance.now();
  const result = await ctx.scan();
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 1000, `redaction took ${elapsed.toFixed(1)} ms`);
  assert.equal(result.details.stdoutTruncated, true);
  assert.equal(result.details.stderrTruncated, true);
  assert.ok(result.content[0].text.length < 19_000);
});

test("redacts complete secrets before truncating at display boundaries", async (t) => {
  const ctx = await setup(t, () => ({
    code: 0,
    stdout: " ".repeat(11_990) + "sk-" + "x".repeat(32),
    stderr: "NPM_TOKEN=synthetic-token\nCUSTOM_API_KEY: synthetic-key\napi_key=lower-key",
  }));
  const result = await ctx.scan();
  const text = result.content[0].text;
  for (const secret of ["sk-", "synthetic-token", "synthetic-key", "lower-key"]) {
    assert.equal(text.includes(secret), false);
  }
  assert.match(text, /NPM_TOKEN=\[REDACTED\]/);
  assert.match(text, /CUSTOM_API_KEY: \[REDACTED\]/);
  assert.match(text, /api_key=\[REDACTED\]/);
});

test("masks unlabeled configured values in success output and runner failures", async (t) => {
  const key = "opaque-pi-placeholder";
  const saved = process.env.MINIMAX_API_KEY;
  process.env.MINIMAX_API_KEY = key;
  t.after(() => {
    if (saved === undefined) delete process.env.MINIMAX_API_KEY;
    else process.env.MINIMAX_API_KEY = saved;
  });
  const ctx = await setup(t, () => ({
    code: 0, stdout: " ".repeat(11996) + key, stderr: "human label " + key,
  }));
  const text = (await ctx.scan()).content[0].text;
  assert.ok(!text.includes("opaq"));
  assert.ok(text.includes("human label [REDACTED]"));
  const failing = await setup(t, () => { throw new Error("runner: " + key); });
  await assert.rejects(failing.scan(), { message: "runner: [REDACTED]" });
});

test("finds the Windows virtualenv executable without a PATH fallback", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  rmSync(ctx.bin);
  const windowsBin = join(ctx.root, "install/.venv/Scripts/skillspector.exe");
  mkdirSync(dirname(windowsBin), { recursive: true });
  writeFileSync(windowsBin, "unused mocked executable");
  const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "win32" });
  try {
    await ctx.scan();
    assert.equal(ctx.calls[0].command, windowsBin);
  } finally {
    Object.defineProperty(process, "platform", originalPlatform);
  }
});

for (const [noLlm, timeout] of [[undefined, 120000], [true, 120000], [false, 630000]]) {
  test(`uses ${timeout}ms for noLlm=${noLlm}`, async (t) => {
    const ctx = await setup(t);
    await ctx.scan({ noLlm });
    assert.equal(ctx.calls[0].options.timeout, timeout);
    assert.equal(ctx.calls[0].args.includes("--no-llm"), noLlm ?? true);
  });
}

test("uses an absolute operator override and preserves URL targets", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  process.env.SKILLSPECTOR_BIN = join(ctx.root, "custom-cli");
  writeFileSync(process.env.SKILLSPECTOR_BIN, "unused");
  await ctx.scan({ target: "https://example.test/skill", noLlm: false, format: "json" });
  assert.equal(ctx.calls[0].command, process.env.SKILLSPECTOR_BIN);
  assert.deepEqual(ctx.calls[0].args, ["scan", "https://example.test/skill", "--format", "json"]);
});

test("keeps nested local paths local and scans workspace inputs without a prompt", async (t) => {
  const ctx = await setup(t);
  mkdirSync(join(ctx.workspace, "owner/repo"), { recursive: true });
  mkdirSync(join(ctx.workspace, "rules"));
  for (const target of ["owner/repo", join(ctx.workspace, "SKILL.md"), "  ./SKILL.md  "]) {
    await ctx.scan({ target, yaraRulesDir: "rules" }, { hasUI: false });
    assert.equal(ctx.calls.at(-1).args[1], realpathSync(resolve(ctx.workspace, target.trim())));
    assert.equal(ctx.calls.at(-1).args.at(-1), join(ctx.workspace, "rules"));
  }
  assert.equal(ctx.prompts.length, 0);
});

test("never passes a dash-led target to the CLI as an option", async (t) => {
  const ctx = await setup(t);
  await assert.rejects(ctx.scan({ target: "--output=/tmp/x" }, { hasUI: false }));
  assert.equal(ctx.calls.length, 0);
  writeFileSync(join(ctx.workspace, "-skill"), "synthetic skill");
  await ctx.scan({ target: "./-skill" }, { hasUI: false });
  assert.deepEqual(ctx.calls[0].args.slice(0, 2), ["scan", join(ctx.workspace, "-skill")]);
  assert.equal(ctx.prompts.length, 0);
});

test("Windows input and report aliases are never resolved before consent", async (t) => {
  let approve = async () => false;
  const ctx = await setup(t, undefined, () => approve());
  const external = join(ctx.root, "rules");
  const alias = join(ctx.workspace, "alias");
  mkdirSync(external);
  writeFileSync(join(external, "SKILL.md"), "inert");
  symlinkSync(external, alias, "junction");
  const resolutions = [];
  const native = fs.realpathSync;
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  let inspector;
  let inspectorUnavailable = false;
  if (process.platform !== "win32") {
    const bundled = join(ctx.root, "install/.venv/Scripts/python.exe");
    mkdirSync(dirname(bundled), { recursive: true });
    writeFileSync(bundled, "mock native inspector");
    // Exercise the Pi protocol with inert entries; the Windows CI job uses NtOpenFile.
    inspector = t.mock.method(childProcess, "spawnSync", (exe, args, options) => {
      assert.equal(exe, join(ctx.root, "install/.venv/Scripts/python.exe"));
      assert.deepEqual(args.slice(0, 3), ["-I", "-S", join(ctx.root, "install/src/skillspector/windows_path.py")]);
      assert.equal(options.cwd, join(ctx.root, "install"));
      if (inspectorUnavailable) return { status: null };
      const [, , , path, mode] = args;
      let kind = "unknown";
      if (path !== alias && !path.startsWith(alias + sep)) {
        const info = fs.lstatSync(path, { throwIfNoEntry: false });
        kind = !info ? "missing" : info.isDirectory() ? "directory" : info.isFile() ? "file" : "unknown";
        if (kind === "directory" && mode === "--directory-id") {
          const directory = fs.lstatSync(path, { bigint: true });
          kind = `directory:${directory.dev}:${directory.ino}`;
        }
      }
      return { status: 0, stdout: kind };
    });
  }

  Object.defineProperty(process, "platform", { value: "win32" });
  process.env.SKILLSPECTOR_BIN = ctx.bin;
  const probe = t.mock.method(fs, "realpathSync", (path, ...args) => {
    if (path === alias || String(path).startsWith(alias + sep)) {
      resolutions.push(path);
    }
    return native(path, ...args);
  });
  syncBuiltinESMExports();
  try {
    for (const inputs of [{ target: join(alias, "SKILL.md") }, { yaraRulesDir: alias }]) {
      await assert.rejects(ctx.scan(inputs), /not approved/);
      await assert.rejects(ctx.scan(inputs, { hasUI: false }), /require user confirmation/);
    }
    await assert.rejects(ctx.scan({ output: join(alias, "result.json") }), /within the current workspace/);
    assert.deepEqual(resolutions, []);
    assert.equal(ctx.calls.length, 0);
    await ctx.scan({}, { hasUI: false });
    for (const value of [String.raw`\\?\C:\Windows`, String.raw`\\.\pipe\named`, "log.txt:stream", "COM1.txt"]) {
      await assert.rejects(ctx.scan({ target: value }), /device paths/);
    }
    const promptCount = ctx.prompts.length;
    approve = async () => true;
    await ctx.scan({ yaraRulesDir: alias });
    const canonical = native(alias);
    const [lexicalPrompt, canonicalPrompt] = ctx.prompts.slice(promptCount);
    assert.equal(ctx.prompts.length, promptCount + 2);
    assert.ok(lexicalPrompt.message.includes(JSON.stringify(alias)));
    assert.ok(canonicalPrompt.message.includes(JSON.stringify(canonical)));
    assert.equal(ctx.calls.at(-1).args.at(-1), canonical);
    assert.ok(resolutions.includes(alias));
    const nested = join(ctx.workspace, "Nested");
    mkdirSync(nested);
    writeFileSync(join(nested, "Example.md"), "inert");
    const target = platform.value === "win32" ? "nested/example.md" : "Nested/Example.md";
    await ctx.scan({ target, output: "Nested/report.json" }, { hasUI: false });
    assert.equal(ctx.publications.at(-1).destination, join(nested, "report.json"));
    assert.match(ctx.publications.at(-1).device, /^\d+$/);
    assert.match(ctx.publications.at(-1).inode, /^\d+$/);
    assert.equal(readFileSync(join(nested, "report.json"), "utf8"), "new report");
    const previousCalls = ctx.calls.length;
    // A known ordinary input can become an alias while another input awaits approval.
    const ordinary = join(ctx.workspace, "ordinary");
    mkdirSync(ordinary);
    let swapped = false;
    approve = async () => {
      if (!swapped) {
        renameSync(ordinary, join(ctx.workspace, "old"));
        symlinkSync(external, ordinary, "junction");
        swapped = true;
      }
      return true;
    };
    let changedTargetResolutions = 0;
    const changed = t.mock.method(fs, "realpathSync", (path, ...args) => {
      if (path === ordinary) ++changedTargetResolutions;
      return native(path, ...args);
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(ctx.scan({ target: ordinary, yaraRulesDir: external }), /input path changed/);
      assert.equal(changedTargetResolutions, 0);
      assert.equal(ctx.calls.length, previousCalls);
    } finally {
      changed.mock.restore();
      syncBuiltinESMExports();
    }
    const interpreter = join(ctx.root, "install/.venv/Scripts/python.exe");
    if (platform.value === "win32") renameSync(interpreter, interpreter + ".parked");
    inspectorUnavailable = true;
    try {
      await assert.rejects(ctx.scan({}, { hasUI: false }), /require user confirmation/);
      await assert.rejects(ctx.scan({ output: "out.json" }), /within the current workspace/);
      assert.equal(ctx.calls.length, previousCalls);
    } finally {
      if (platform.value === "win32") renameSync(interpreter + ".parked", interpreter);
    }

  } finally {
    probe.mock.restore();
    inspector?.mock.restore();
    syncBuiltinESMExports();
    Object.defineProperty(process, "platform", platform);
  }
});

test("Windows standalone CLI supplies its own interpreter for local headless scans", {
  skip: process.platform !== "win32" || !process.env.SKILLSPECTOR_TEST_STANDALONE_BIN,
}, async (t) => {
  let report;
  const ctx = await setup(t, ({ command, args, options, output }) => {
    if (output) rmSync(output, { force: true }); // Drop the test harness's placeholder report.
    const result = childProcess.spawnSync(command, args, { cwd: options.cwd, encoding: "utf8", timeout: options.timeout });
    if (result.status === 0) report = JSON.parse(result.stdout);
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
  });
  const bin = process.env.SKILLSPECTOR_TEST_STANDALONE_BIN;
  process.env.SKILLSPECTOR_BIN = bin.replaceAll("\\", "/");
  rmSync(join(ctx.root, "install/.venv"), { recursive: true });
  const result = await ctx.scan({ format: "json" }, { hasUI: false });
  assert.equal(result.details.code, 0);
  assert.equal(ctx.calls.at(-1).command, process.env.SKILLSPECTOR_BIN);
  assert.equal(report.execution_successful, true);
  assert.ok(report.components.some(component => component.path === "SKILL.md"));
  assert.equal(ctx.prompts.length, 0);
  await assert.rejects(ctx.scan({ output: "out.json" }, { hasUI: false }), /Safe file output is unsupported/);
  assert.equal(ctx.publications.length, 0);
  assert.equal(existsSync(join(ctx.workspace, "out.json")), false);

  const alias = join(ctx.workspace, "alias");
  symlinkSync(ctx.root, alias, "junction");
  await assert.rejects(ctx.scan({ target: alias }, { hasUI: false }), /require user confirmation/);
  const calls = ctx.calls.length;
  await assert.rejects(ctx.scan({ output: join(alias, "report") }), /within the current workspace/);
  assert.equal(ctx.calls.length, calls);

  let reply;
  const probe = t.mock.method(childProcess, "spawnSync", (exe, args, options) => {
    assert.equal(exe, process.env.SKILLSPECTOR_BIN);
    assert.deepEqual(args, ["--pi-path-interpreter"]);
    assert.equal(options.cwd, join(ctx.root, "install"));
    assert.equal(options.env.PATH, "");
    assert.equal(options.env.PYTHONSAFEPATH, "1");
    assert.equal(options.env.PYTHONPATH, undefined);
    assert.equal(options.env.SKILLSPECTOR_PI_TEST_SECRET, undefined);
    return { status: 0, stdout: reply };
  });
  syncBuiltinESMExports();
  const previousSecret = process.env.SKILLSPECTOR_PI_TEST_SECRET;
  process.env.SKILLSPECTOR_PI_TEST_SECRET = "fixture";
  try {
    for (const path of ["relative.exe", "C:\\tmp\\other.exe", "C:\\tmp\\python.exe:stream",
      "\\\\server\\share\\python.exe", "\\\\?\\C:\\tmp\\python.exe", "C:\\NUL\\python.exe"]) {
      reply = JSON.stringify(["skillspector.pi.python.v1", path]);
      await assert.rejects(ctx.scan({}, { hasUI: false }), /Update the configured SkillSpector CLI/);
    }
    reply = "unknown CLI option";
    await assert.rejects(ctx.scan({ output: "out.json" }), /Update the configured SkillSpector CLI/);
    assert.equal(ctx.calls.length, calls);
  } finally {
    if (previousSecret === undefined) delete process.env.SKILLSPECTOR_PI_TEST_SECRET;
    else process.env.SKILLSPECTOR_PI_TEST_SECRET = previousSecret;
    probe.mock.restore();
    syncBuiltinESMExports();
  }
});

test("requires approval before exposing external targets or YARA rules to the CLI", async (t) => {
  const ctx = await setup(t);
  const secret = join(ctx.root, "private.md");
  const rules = join(ctx.root, "rules");
  writeFileSync(secret, "synthetic private content");
  mkdirSync(rules);
  symlinkSync(secret, join(ctx.workspace, "linked.md"));
  symlinkSync(rules, join(ctx.workspace, "rules"));
  for (const params of [
    { target: secret },
    { target: "../private.md" },
    { target: "linked.md" },
    { yaraRulesDir: rules },
    { yaraRulesDir: "../rules" },
    { yaraRulesDir: "rules" },
    { target: "https://example.test/skill.zip" },
    { target: "git@github.com:owner/repo.git" },
  ]) {
    await assert.rejects(ctx.scan(params), /not approved/);
    await assert.rejects(ctx.scan(params, { hasUI: false }), /require user confirmation/);
  }
  assert.equal(ctx.calls.length, 0);
  assert.equal(ctx.prompts.length, 8);
  assert.equal(readFileSync(secret, "utf8"), "synthetic private content");
  const windows = process.platform === "win32";
  assert.ok(ctx.prompts[2].message.includes(JSON.stringify(windows ? join(ctx.workspace, "linked.md") : secret)));
  assert.ok(ctx.prompts[5].message.includes(JSON.stringify(windows ? join(ctx.workspace, "rules") : rules)));
});

test("shows directional controls as visible escapes and scans the approved original paths", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  const controls = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069";
  const name = "ملف-" + controls;
  const target = join(ctx.root, name);
  const rules = join(ctx.root, "בדיקה-" + controls);
  writeFileSync(target, "sample");
  mkdirSync(rules);
  symlinkSync(rules, join(ctx.workspace, "rules"));
  await ctx.scan({ target, yaraRulesDir: "rules" });
  const remote = "https://example.test/" + name;
  await ctx.scan({ target: remote });
  assert.equal(ctx.calls[0].args[1], target);
  assert.equal(ctx.calls[0].args.at(-1), rules);
  assert.equal(ctx.calls[1].args[1], remote);
  assert.ok(ctx.prompts.some(({ message }) => /Read external YARA rules:.*בדיקה-/.test(message)));
  assert.match(ctx.prompts[0].message, /ملف-/);
  for (const {message} of ctx.prompts) {
    assert.doesNotMatch(message, /\p{Bidi_Control}/u);
    for (const ch of controls) assert.ok(message.includes("\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")));
  }
});

test("approves canonical external scope and preserves the CLI target symlink policy", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  writeFileSync(join(ctx.root, "private.md"), "synthetic private content");
  mkdirSync(join(ctx.root, "rules"));
  symlinkSync(ctx.root, join(ctx.workspace, "external"));
  await ctx.scan({ target: "external/private.md", yaraRulesDir: "external/rules" });
  assert.equal(ctx.prompts.length, process.platform === "win32" ? 2 : 1);
  assert.match(ctx.prompts.at(-1).message, /Read external scan target:/);
  assert.match(ctx.prompts.at(-1).message, /Read external YARA rules:/);
  assert.equal(ctx.calls[0].args[1], join(ctx.workspace, "external/private.md"));
  assert.equal(ctx.calls[0].args.at(-1), join(ctx.root, "rules"));
});

for (const approveResolved of [true, false]) {
  test(`external YARA aliases require a second confirmation: approved=${approveResolved}`, async (t) => {
    let confirmations = 0;
    const ctx = await setup(t, undefined, async () => ++confirmations === 1 || approveResolved);
    const rules = join(ctx.root, "rules");
    const alias = join(ctx.root, "rules-alias");
    mkdirSync(rules);
    symlinkSync(rules, alias);
    const scan = ctx.scan({ yaraRulesDir: "../rules-alias" });
    if (approveResolved) {
      await scan;
      assert.equal(ctx.calls[0].args.at(-1), rules);
    } else {
      await assert.rejects(scan, /not approved/);
      assert.equal(ctx.calls.length, 0);
    }
    assert.equal(ctx.prompts.length, 2);
    assert.ok(ctx.prompts[0].message.includes(JSON.stringify(alias)));
    assert.ok(ctx.prompts[1].message.includes(JSON.stringify(rules)));
  });
}

test("treats local git@ paths as canonical local reads", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  mkdirSync(join(ctx.workspace, "git@notes"));
  writeFileSync(join(ctx.workspace, "git@notes", "local.md"), "local notes");
  writeFileSync(join(ctx.root, "private.md"), "synthetic private content");
  await ctx.scan({ target: "git@notes/local.md" }, { hasUI: false });
  assert.equal(ctx.calls[0].args[1], join(ctx.workspace, "git@notes", "local.md"));
  assert.equal(ctx.prompts.length, 0);
  await ctx.scan({ target: "git@notes/../../private.md" });
  assert.equal(ctx.calls[1].args[1], join(ctx.root, "private.md"));
  assert.equal(ctx.prompts.length, 1);
  assert.match(ctx.prompts[0].message, /Read external scan target:/);
  assert.ok(ctx.prompts[0].message.includes(JSON.stringify(join(ctx.root, "private.md"))));
  assert.doesNotMatch(ctx.prompts[0].message, /Fetch remote/);
});

test("does not launch until approval arrives or after a canceled dialog", async (t) => {
  const ctx = await setup(t, undefined, () => new Promise(() => {}));
  const controller = new AbortController();
  const scan = ctx.scan({ target: "https://example.test/skill.zip" }, {}, controller.signal);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(ctx.calls.length, 0);
  controller.abort();
  await assert.rejects(scan, /abort/i);
  assert.equal(ctx.calls.length, 0);
});

test("rejects input aliases retargeted while awaiting approval", async (t) => {
  const ctx = await setup(t, undefined, async ({ workspace, root }) => {
    renameSync(join(workspace, "SKILL.md"), join(workspace, "original.md"));
    symlinkSync(join(root, "private.md"), join(workspace, "SKILL.md"));
    return true;
  });
  writeFileSync(join(ctx.root, "private.md"), "synthetic private content");
  mkdirSync(join(ctx.root, "rules"));
  await assert.rejects(ctx.scan({ yaraRulesDir: "../rules" }), /input path changed/);
  assert.equal(ctx.calls.length, 0);
});

test("rejects remote YARA directories instead of treating them as scan targets", async (t) => {
  const ctx = await setup(t, undefined, async () => true);
  await assert.rejects(ctx.scan({ yaraRulesDir: "https://example.test/rules" }), /local directory/);
  assert.equal(ctx.calls.length, 0);
  assert.equal(ctx.prompts.length, 0);
});

test("never resolves a workspace executable through PATH or a relative override", async (t) => {
  const ctx = await setup(t);
  rmSync(ctx.bin);
  writeFileSync(join(ctx.workspace, "skillspector"), "unused attacker executable");
  for (const value of [undefined, "skillspector", "./skillspector", "../skillspector"]) {
    if (value === undefined) delete process.env.SKILLSPECTOR_BIN;
    else process.env.SKILLSPECTOR_BIN = value;
    await assert.rejects(ctx.scan(), /absolute executable path/);
  }
  assert.equal(ctx.calls.length, 0);
});

test("publishes relative and absolute in-workspace reports and replaces regular files", async (t) => {
  const ctx = await setup(t);
  mkdirSync(join(ctx.workspace, "reports"));
  for (const output of ["reports/result.json", join(ctx.workspace, "reports/result.json")]) {
    const destination = resolve(ctx.workspace, output);
    writeFileSync(destination, "old report");
    const result = await ctx.scan({ output });
    assert.equal(readFileSync(destination, "utf8"), "new report");
    assert.equal(result.details.outputPath, destination);
    assert.notEqual(ctx.calls.at(-1).output, destination);
    const publication = ctx.publications.at(-1);
    assert.equal(publication.command, ctx.bin);
    assert.equal(publication.source, ctx.calls.at(-1).output);
    assert.equal(publication.destination, destination);
    const parent = statSync(dirname(destination), { bigint: true });
    assert.equal(publication.device, String(parent.dev));
    assert.equal(publication.inode, String(parent.ino));
    assert.equal(existsSync(dirname(ctx.calls.at(-1).output)), false);
    assert.deepEqual(readdirSync(dirname(destination)), ["result.json"]);
  }
});

test("new and replaced reports remain private under a permissive umask", { skip: process.platform === "win32" }, async (t) => {
  const previousUmask = process.umask(0o022);
  t.after(() => process.umask(previousUmask));
  const ctx = await setup(t);
  writeFileSync(join(ctx.workspace, "existing.txt"), "private report", { mode: 0o600 });
  for (const output of ["existing.txt", "new.txt"]) {
    await ctx.scan({ output });
    assert.equal(statSync(join(ctx.workspace, output)).mode & 0o777, 0o600);
    assert.equal(readFileSync(join(ctx.workspace, output), "utf8"), "new report");
  }
});

test("rejects absolute and parent-relative escapes before invoking CLI", async (t) => {
  const ctx = await setup(t);
  const outside = join(ctx.root, "outside.txt");
  writeFileSync(outside, "preserve");
  for (const output of [outside, "../outside.txt", "../workspace-other/report", "."]) {
    await assert.rejects(ctx.scan({ output }), /within the current workspace/);
  }
  assert.equal(readFileSync(outside, "utf8"), "preserve");
  assert.equal(ctx.calls.length, 0);
});

test("rejects symlinked parents, symlink files, and dangling symlinks", async (t) => {
  const ctx = await setup(t);
  const outside = join(ctx.root, "outside.txt");
  writeFileSync(outside, "preserve");
  symlinkSync(ctx.root, join(ctx.workspace, "escape"));
  symlinkSync(outside, join(ctx.workspace, "linked.txt"));
  symlinkSync(join(ctx.root, "missing.txt"), join(ctx.workspace, "dangling.txt"));
  for (const output of ["escape/outside.txt", "linked.txt", "dangling.txt"]) {
    await assert.rejects(ctx.scan({ output }), /within the current workspace|regular file/);
  }
  assert.equal(readFileSync(outside, "utf8"), "preserve");
  assert.equal(existsSync(join(ctx.root, "missing.txt")), false);
  assert.equal(ctx.calls.length, 0);
});

test("replacing a hardlinked report does not alter the outside inode", async (t) => {
  const ctx = await setup(t);
  const outside = join(ctx.root, "outside.txt");
  writeFileSync(outside, "preserve");
  linkSync(outside, join(ctx.workspace, "report.txt"));
  await ctx.scan({ output: "report.txt" });
  assert.equal(readFileSync(outside, "utf8"), "preserve");
  assert.equal(readFileSync(join(ctx.workspace, "report.txt"), "utf8"), "new report");
});

test("rechecks a report parent changed during the scan and cleans private output", async (t) => {
  const ctx = await setup(t, ({ root, workspace }) => {
    renameSync(join(workspace, "reports"), join(workspace, "original-reports"));
    symlinkSync(root, join(workspace, "reports"));
  });
  mkdirSync(join(ctx.workspace, "reports"));
  await assert.rejects(ctx.scan({ output: "reports/result.txt" }), /within the current workspace/);
  assert.equal(existsSync(join(ctx.root, "result.txt")), false);
  assert.equal(existsSync(dirname(ctx.calls[0].output)), false);
  assert.equal(ctx.publications.length, 0);
});

test("rejects a report parent replaced by another in-workspace directory during the scan", async (t) => {
  const ctx = await setup(t, ({ workspace }) => {
    renameSync(join(workspace, "reports"), join(workspace, "original-reports"));
    mkdirSync(join(workspace, "reports"));
  });
  mkdirSync(join(ctx.workspace, "reports"));
  await assert.rejects(ctx.scan({ output: "reports/result.txt" }), /Report output directory changed during the scan/);
  assert.equal(ctx.publications.length, 0);
  assert.deepEqual(readdirSync(join(ctx.workspace, "reports")), []);
  assert.deepEqual(readdirSync(join(ctx.workspace, "original-reports")), []);
  assert.equal(existsSync(dirname(ctx.calls[0].output)), false);
});

test("rejects a report whose parent is a file before the scan", async (t) => {
  const ctx = await setup(t);
  writeFileSync(join(ctx.workspace, "reports"), "not a directory");
  await assert.rejects(ctx.scan({ output: "reports/result.txt" }), /Report output parent must be a directory/);
  assert.equal(ctx.calls.length, 0);
  assert.equal(ctx.publications.length, 0);
});

test("explains that an older CLI cannot publish the report", async (t) => {
  const ctx = await setup(t, undefined, undefined, () => ({
    code: 2,
    stderr: "Usage: skillspector [OPTIONS] COMMAND [ARGS]...\nError: No such command 'publish-report'.",
  }));
  const destination = join(ctx.workspace, "report.txt");
  writeFileSync(destination, "preserve");
  await assert.rejects(ctx.scan({ output: "report.txt" }), /cannot publish Pi reports; update SkillSpector/);
  assert.equal(readFileSync(destination, "utf8"), "preserve");
});

test("does not fall back to a pathname-based write if safe publication fails", async (t) => {
  const ctx = await setup(t, undefined, undefined, () => ({
    code: 2,
    stderr: "Report output directory changed.",
  }));
  const destination = join(ctx.workspace, "report.txt");
  writeFileSync(destination, "preserve");
  await assert.rejects(ctx.scan({ output: "report.txt" }), /Report output directory changed/);
  assert.equal(readFileSync(destination, "utf8"), "preserve");
  assert.equal(existsSync(dirname(ctx.calls[0].output)), false);
});

test("rejects a report replaced by a symlink during the scan", async (t) => {
  const ctx = await setup(t, ({ root, workspace }) => {
    rmSync(join(workspace, "report.txt"), { force: true });
    symlinkSync(join(root, "outside.txt"), join(workspace, "report.txt"));
  });
  writeFileSync(join(ctx.root, "outside.txt"), "preserve");
  await assert.rejects(ctx.scan({ output: "report.txt" }), /regular file/);
  assert.equal(readFileSync(join(ctx.root, "outside.txt"), "utf8"), "preserve");
  assert.equal(existsSync(dirname(ctx.calls[0].output)), false);
});

test("preserves generated reports when the scanner returns exit 1 or 2", async (t) => {
  for (const code of [1, 2]) {
    await t.test(`exit ${code}`, async (t) => {
      const report = JSON.stringify({ execution_successful: code !== 2 });
      const ctx = await setup(t, ({ output }) => {
        writeFileSync(output, report);
        return { code, stderr: "scan failed" };
      });
      writeFileSync(join(ctx.workspace, "existing.json"), "old report");
      for (const output of ["existing.json", "new.json"]) {
        await assert.rejects(ctx.scan({ format: "json", output }), new RegExp(`exit code ${code}`));
        const destination = join(ctx.workspace, output);
        assert.equal(readFileSync(destination, "utf8"), report);
        if (process.platform !== "win32") assert.equal(statSync(destination).mode & 0o777, 0o600);
        assert.equal(existsSync(dirname(ctx.calls.at(-1).output)), false);
      }
      assert.deepEqual(readdirSync(ctx.workspace), ["SKILL.md", "existing.json", "new.json"]);
    });
  }
});

test("cleans staged reports after operational failure, cancellation, and missing output", async (t) => {
  for (const failure of ["status", "empty", "symlink", "cancel", "missing", "killed"]) {
    await t.test(failure, async (t) => {
      const ctx = await setup(t, ({ output, workspace }) => {
        if (failure === "cancel") throw new Error("cancelled");
        if (["status", "missing", "symlink"].includes(failure)) rmSync(output);
        if (failure === "empty") writeFileSync(output, "");
        if (failure === "symlink") symlinkSync(join(workspace, "report.txt"), output);
        return { code: failure === "missing" ? 0 : failure === "killed" ? 137 : 2, stderr: "synthetic failure" };
      });
      writeFileSync(join(ctx.workspace, "report.txt"), "preserve");
      await assert.rejects(ctx.scan({ output: "report.txt" }));
      assert.equal(readFileSync(join(ctx.workspace, "report.txt"), "utf8"), "preserve");
      assert.equal(existsSync(dirname(ctx.calls[0].output)), false);
      assert.deepEqual(readdirSync(ctx.workspace), ["SKILL.md", "report.txt"]);
    });
  }
});


test("rejects external headless paths uniformly before checking their existence", async (t) => {
  const ctx = await setup(t);
  writeFileSync(join(ctx.root, "existing.md"), "private");
  for (const target of ["../existing.md", "../missing.md"]) {
    await assert.rejects(ctx.scan({ target }, { hasUI: false }), /require user confirmation/);
  }
  assert.equal(ctx.calls.length, 0);
});

test("rejects invalid output and pre-canceled calls before showing a dialog", async (t) => {
  const ctx = await setup(t);
  await assert.rejects(ctx.scan({ target: "https://example.test/skill", output: "../report.json" }), /within the current workspace/);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(ctx.scan({ target: "https://example.test/skill" }, {}, controller.signal), /abort/i);
  assert.equal(ctx.prompts.length, 0);
  assert.equal(ctx.calls.length, 0);
});

test("rejects a workspace swapped while a remote target awaits approval", async (t) => {
  const ctx = await setup(t, undefined, async ({ root, workspace }) => {
    renameSync(workspace, join(root, "original-workspace"));
    symlinkSync(root, workspace);
    return true;
  });
  await assert.rejects(ctx.scan({ target: "https://example.test/skill" }), /input path changed/);
  assert.equal(ctx.calls.length, 0);
});

test("gives a clear error for missing workspace targets or rule directories", async (t) => {
  const ctx = await setup(t);
  for (const params of [{ target: "missing.md" }, { yaraRulesDir: "missing-rules" }]) {
    await assert.rejects(ctx.scan(params), /Could not resolve/);
  }
  assert.equal(ctx.calls.length, 0);
  assert.equal(ctx.prompts.length, 0);
});
