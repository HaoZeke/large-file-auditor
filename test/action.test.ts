// Tests against the real thing: git-filter-repo from PyPI, a real repository,
// and the bundled action run as the runner does it, in a Node process with
// INPUT_* variables.
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";

import { build } from "vite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { installFilterRepo, releases } from "../src/filter-repo";

const MIB = 1024 * 1024;
const INSTALL_TIMEOUT = 120_000;

let workspace: string;
let repository: string;
let temporary: string;
let foreignTool: string;
let blobSha: string;

function git(...args: string[]): string {
  const identity = [
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.org",
    "-c",
    "commit.gpgsign=false",
  ];
  return execFileSync("git", [...identity, ...args], {
    cwd: repository,
    encoding: "utf-8",
  }).trim();
}

/** Reads what the action wrote to the file behind GITHUB_OUTPUT. */
function parseOutputs(text: string): Record<string, string> {
  return Object.fromEntries(
    [
      ...text.matchAll(/^(.+?)<<(ghadelimiter_\S+)\r?\n([\s\S]*?)\r?\n\2/gm),
    ].map((match) => [match[1], match[3]]),
  );
}

async function runAction(inputs: Record<string, string>) {
  const outputFile = join(workspace, "output");
  await writeFile(outputFile, "");
  const env: NodeJS.ProcessEnv = { ...process.env };
  const pathName =
    Object.keys(env).find((name) => name.toUpperCase() === "PATH") ?? "PATH";
  Object.assign(env, {
    [pathName]: foreignTool + delimiter + env[pathName],
    GITHUB_OUTPUT: outputFile,
    TMPDIR: temporary,
    TEMP: temporary,
    TMP: temporary,
  });
  for (const [name, value] of Object.entries(inputs)) {
    env[`INPUT_${name.toUpperCase()}`] = value;
  }
  const { status, stdout } = spawnSync(
    process.execPath,
    [join(workspace, "dist", "index.js")],
    {
      cwd: repository,
      env,
      encoding: "utf-8",
    },
  );
  return {
    status,
    stdout,
    outputs: parseOutputs(await readFile(outputFile, "utf-8")),
  };
}

beforeAll(async () => {
  workspace = await mkdtemp(join(tmpdir(), "large-file-auditor-test-"));
  repository = join(workspace, "repository");
  temporary = join(workspace, "tmp");
  foreignTool = join(workspace, "bin");
  await Promise.all(
    [repository, temporary, foreignTool].map((path) => mkdir(path)),
  );

  await writeFile(join(workspace, "package.json"), '{ "type": "module" }');
  await build({
    configFile: resolve("vite.config.ts"),
    logLevel: "error",
    build: { outDir: join(workspace, "dist"), emptyOutDir: true },
  });

  // Some other git-filter-repo comes first on PATH, in the form that each
  // platform can execute.
  await writeFile(
    join(foreignTool, "git-filter-repo"),
    "#!/bin/sh\necho 000000000000\n",
    { mode: 0o755 },
  );
  await writeFile(
    join(foreignTool, "git-filter-repo.cmd"),
    "@echo 000000000000\r\n",
  );

  // The large file is gone from the tip and lives on in the history.
  git("init", "--quiet");
  await writeFile(join(repository, "README.md"), "small\n");
  git("add", ".");
  git("commit", "--quiet", "-m", "Add a readme");
  await writeFile(join(repository, "weights.bin"), randomBytes(2 * MIB));
  git("add", ".");
  git("commit", "--quiet", "-m", "Add the weights");
  blobSha = git("rev-parse", "HEAD:weights.bin");
  git("rm", "--quiet", "weights.bin");
  git("commit", "--quiet", "-m", "Remove the weights");
}, INSTALL_TIMEOUT);

afterAll(async () => {
  await rm(workspace, { recursive: true, force: true });
});

describe("the bundled action", () => {
  it.each(["2.47.0", "2.38.0"])(
    "finds a deleted large blob with git-filter-repo %s",
    async (version) => {
      const { status, stdout, outputs } = await runAction({
        "file-size-threshold": "1M",
        "git-filter-repo-version": version,
      });

      expect(stdout).toContain(
        `Using git-filter-repo ${version} (${releases.get(version)!.id})`,
      );
      expect(outputs["git-filter-repo-version"]).toBe(version);
      expect(outputs["large-files-found"]).toBe("true");
      expect(JSON.parse(outputs["large-files-list"])).toEqual([
        { path: "weights.bin", blobSha, sizeBytes: 2 * MIB, sizeHuman: "2 MB" },
      ]);
      expect(stdout).toMatch(new RegExp(`^::error::.*${blobSha}`, "m"));
      expect(status).toBe(1);
      expect(await readdir(temporary)).toEqual([]);
    },
    INSTALL_TIMEOUT,
  );

  it(
    "passes a history without large files, with the default version",
    async () => {
      const metadata = await readFile("action.yml", "utf-8");
      const version = metadata.match(
        /^ {2}git-filter-repo-version:\n(?: {4}.*\n)*? {4}default: '(.+)'$/m,
      )![1];

      const { status, outputs } = await runAction({
        "file-size-threshold": "3M",
        "git-filter-repo-version": version,
      });

      expect(outputs).toEqual({
        "git-filter-repo-version": version,
        "large-files-found": "false",
        "large-files-list": "[]",
      });
      expect(status).toBe(0);
      expect(await readdir(temporary)).toEqual([]);
    },
    INSTALL_TIMEOUT,
  );

  it(
    "skips the blobs that the repository names, and no others",
    async () => {
      const known = join(workspace, "large-blobs.txt");
      const inputs = {
        "file-size-threshold": "1M",
        "git-filter-repo-version": "2.47.0",
        "known-blobs": known,
      };

      await writeFile(known, `# Weights\n${blobSha} weights.bin\n`);
      expect((await runAction(inputs)).status).toBe(0);

      await writeFile(known, `# ${blobSha}\n${"0".repeat(40)} weights.bin\n`);
      const { status, stdout } = await runAction(inputs);
      expect(stdout).toContain(`goes into ${known}, by its SHA`);
      expect(status).toBe(1);

      await rm(known);
      expect((await runAction(inputs)).status).toBe(1);
    },
    INSTALL_TIMEOUT,
  );

  it("fails for a version it does not know and names those it does", async () => {
    const { status, stdout, outputs } = await runAction({
      "file-size-threshold": "1M",
      "git-filter-repo-version": "2.46.0",
    });

    expect(stdout).toContain(
      '::error::Unknown git-filter-repo version "2.46.0".',
    );
    expect(stdout).toContain([...releases.keys()].join(", "));
    expect(outputs).toEqual({});
    expect(status).toBe(1);
    expect(await readdir(temporary)).toEqual([]);
  });
});

describe("installFilterRepo", () => {
  it.concurrent.each([...releases])(
    "installs %s, which reports the listed id",
    async (version, release) => {
      const directory = await mkdtemp(join(temporary, "install-"));
      const tool = await installFilterRepo(version, release, directory);

      const id = execFileSync(tool.command, [...tool.args, "--version"], {
        encoding: "utf-8",
      });
      expect(id.trim()).toBe(release.id);
      await rm(directory, { recursive: true });
    },
    INSTALL_TIMEOUT,
  );

  it(
    "refuses a download whose digest is not the listed one",
    async () => {
      const directory = await mkdtemp(join(temporary, "install-"));
      const release = { ...releases.get("2.47.0")!, sha256: "0".repeat(64) };

      await expect(
        installFilterRepo("2.47.0", release, directory),
      ).rejects.toThrow(
        /^Could not install git-filter-repo 2\.47\.0:[\s\S]*DO NOT MATCH THE HASHES/,
      );
      expect(await readdir(directory)).toEqual(["requirements.txt"]);
      await rm(directory, { recursive: true });
    },
    INSTALL_TIMEOUT,
  );
});
