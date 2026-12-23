import * as core from "@actions/core";
import * as exec from "@actions/exec";
import * as fs from "fs/promises";
import * as path from "path";

export interface Release {
  /**
   * What the release prints for `--version`: the start of its script's git
   * blob hash. git-filter-repo does not print its release number.
   */
  id: string;
  /** Digest of the wheel on PyPI. */
  sha256: string;
}

/** How to run git-filter-repo. */
export interface FilterRepo {
  command: string;
  args: string[];
}

/**
 * The releases this action can run. A new one needs the digest of its wheel
 * from PyPI and its id; the tests install every entry and compare the id.
 * 2.23.0 is missing because it has no `--version`.
 */
// prettier-ignore
export const releases: ReadonlyMap<string, Release> = new Map([
  ["2.24.0", { id: "f3e8e0f8a87c", sha256: "da47049ad71ae3edfc061843585a4f513bcf2deb5846ba4e706ba46f8a7b9021" }],
  ["2.25.0", { id: "c4a90f02259c", sha256: "e0c1006530edaa07df0e70828f6292374c93c5111caed3e8a3ae9450b05f5dbe" }],
  ["2.26.0", { id: "3ee9063786b4", sha256: "e2d57941b6eb74c8807e2ec6bb71ec436647ac6ce1b9ccfcd161866e0b1b33e3" }],
  ["2.27.0", { id: "51d734615ce9", sha256: "0ad8736e5b3428392f4fb4074d7da74e92fe956fcac65c5eebe39682010c9ec9" }],
  ["2.27.1", { id: "bf25ea7ac6dc", sha256: "15ef399708efb4ca7b6b2db597e168c9d24e0328de1e2c37c040b0233aa869af" }],
  ["2.28.0", { id: "ac039ecc095d", sha256: "33904a2589b28f78dc5907fd143435847f01e816a1c68a41ca79138f72239a1d" }],
  ["2.29.0", { id: "10401e45d5f0", sha256: "9096b9dbd420eede5ce128bb8edae4d632e9b4bfd1a5d52f1d73e0b7b1da3c0a" }],
  ["2.32.0", { id: "3c2f87e20b4f", sha256: "a1f4e8273bbb87c4949ab564b4be2ae4396b8993afff74db21356103e89cfd80" }],
  ["2.33.0", { id: "b91bd96fbda3", sha256: "552650cbd5aadffacf90f1ea29e0bb7258aa2772409b626640a38907fe01c2cf" }],
  ["2.34.0", { id: "22826b5a68b6", sha256: "cded6aa06d0acbe81e6330055f63bc4757048c91abad70e676605161f66ad62a" }],
  ["2.38.0", { id: "ae71fad1d03f", sha256: "c2646206dfdbf06ce27c06c5b77ea33209d8e32d1e33f6bd4c25b1ccc59f9864" }],
  ["2.45.0", { id: "eb5179299436", sha256: "63cd3208b92309e473e3d69e90195b445751d34be16880f6ffd5998c846bdefd" }],
  ["2.47.0", { id: "a40bce548d2c", sha256: "2cd04929b9024e83e65db571cbe36aec65ead0cb5f9ec5abe42158654af5ad83" }],
]);

/**
 * Finds git-filter-repo at exactly `version`: the one on PATH when it is that
 * release, otherwise the wheel from PyPI, installed into `directory`.
 */
export async function getFilterRepo(
  version: string,
  directory: string,
): Promise<FilterRepo> {
  const release = releases.get(version);
  if (!release) {
    throw new Error(
      `Unknown git-filter-repo version "${version}". Known versions: ${[...releases.keys()].join(", ")}.`,
    );
  }

  let tool: FilterRepo = { command: "git-filter-repo", args: [] };
  const id = await reportedId(tool);
  if (id !== release.id) {
    core.info(
      `Installing git-filter-repo ${version} from PyPI (on PATH: ${id ?? "none"})...`,
    );
    tool = await installFilterRepo(version, release, directory);
  }
  core.info(`Using git-filter-repo ${version} (${release.id}).`);
  return tool;
}

/** Installs a release with pip, which checks the digest of the download. */
export async function installFilterRepo(
  version: string,
  release: Release,
  directory: string,
): Promise<FilterRepo> {
  const python = await findPython();
  const requirements = path.join(directory, "requirements.txt");
  await fs.writeFile(
    requirements,
    `git-filter-repo==${version} --hash=sha256:${release.sha256}\n`,
  );
  const pip = await exec.getExecOutput(
    python,
    [
      "-m",
      "pip",
      "install",
      "--disable-pip-version-check",
      "--no-deps",
      "--only-binary=:all:",
      "--require-hashes",
      `--requirement=${requirements}`,
      `--target=${directory}`,
    ],
    { ignoreReturnCode: true },
  );
  if (pip.exitCode !== 0) {
    throw new Error(
      `Could not install git-filter-repo ${version}:\n${pip.stderr.trim()}`,
    );
  }

  const tool: FilterRepo = {
    command: python,
    args: [path.join(directory, "git_filter_repo.py")],
  };
  const id = await reportedId(tool);
  if (id !== release.id) {
    throw new Error(
      `The installed git-filter-repo ${version} reports "${id ?? ""}" as its version, not "${release.id}".`,
    );
  }
  return tool;
}

async function findPython(): Promise<string> {
  for (const python of ["python3", "python"]) {
    if (await outputOf(python, ["-m", "pip", "--version"])) return python;
  }
  throw new Error(
    "Installing git-filter-repo needs Python 3 with pip, for example from actions/setup-python.",
  );
}

async function reportedId(tool: FilterRepo): Promise<string | undefined> {
  return (await outputOf(tool.command, [...tool.args, "--version"]))?.trim();
}

/** What a command prints, or undefined when it is missing or fails. */
async function outputOf(
  command: string,
  args: string[],
): Promise<string | undefined> {
  try {
    return (await exec.getExecOutput(command, args)).stdout;
  } catch {
    return undefined;
  }
}
