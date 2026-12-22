import * as core from "@actions/core";
import * as exec from "@actions/exec";
import * as fs from "fs/promises";
import * as path from "path";

import { beforeEach, describe, expect, it, vi } from "vitest";

import { getFilterRepo } from "../src/filter-repo";

vi.mock("@actions/exec");
vi.mock("fs/promises");

const ID_2_38_0 = "ae71fad1d03f\n";
const ID_2_47_0 = "a40bce548d2c\n";
const SCRIPT = path.join("work", "git_filter_repo.py");
const REQUIREMENTS = path.join("work", "requirements.txt");

const getExecOutput = vi.mocked(exec.getExecOutput);

/** Answers commands by the start of their command line; the rest is missing. */
function answer(answers: Record<string, string>) {
  getExecOutput.mockImplementation(async (command, args = []) => {
    const line = [command, ...args].join(" ");
    const start = Object.keys(answers).find((key) => line.startsWith(key));
    if (start === undefined) {
      throw new Error(`Unable to locate executable file: ${command}`);
    }
    return { exitCode: 0, stdout: answers[start], stderr: "" };
  });
}

const commandLines = () =>
  getExecOutput.mock.calls.map(([command, args = []]) =>
    [command, ...args].join(" "),
  );

describe("getFilterRepo", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(core, "info").mockImplementation(() => {});
  });

  it("uses the one on PATH when it is the requested release", async () => {
    answer({ "git-filter-repo --version": ID_2_38_0 });

    expect(await getFilterRepo("2.38.0", "work")).toEqual({
      command: "git-filter-repo",
      args: [],
    });
    expect(commandLines()).toEqual(["git-filter-repo --version"]);
    expect(fs.writeFile).not.toHaveBeenCalled();
    expect(core.info).toHaveBeenLastCalledWith(
      "Using git-filter-repo 2.38.0 (ae71fad1d03f).",
    );
  });

  it("installs the requested release when another one is on PATH", async () => {
    answer({
      "git-filter-repo --version": ID_2_38_0,
      "python3 -m pip": "pip 24.0",
      [`python3 ${SCRIPT}`]: ID_2_47_0,
    });

    expect(await getFilterRepo("2.47.0", "work")).toEqual({
      command: "python3",
      args: [SCRIPT],
    });
    expect(fs.writeFile).toHaveBeenCalledWith(
      REQUIREMENTS,
      "git-filter-repo==2.47.0 --hash=sha256:2cd04929b9024e83e65db571cbe36aec65ead0cb5f9ec5abe42158654af5ad83\n",
    );
    expect(commandLines()).toEqual([
      "git-filter-repo --version",
      "python3 -m pip --version",
      `python3 -m pip install --disable-pip-version-check --no-deps --only-binary=:all: --require-hashes --requirement=${REQUIREMENTS} --target=work`,
      `python3 ${SCRIPT} --version`,
    ]);
    expect(core.info).toHaveBeenCalledWith(
      "Installing git-filter-repo 2.47.0 from PyPI (on PATH: ae71fad1d03f)...",
    );
    expect(core.info).toHaveBeenLastCalledWith(
      "Using git-filter-repo 2.47.0 (a40bce548d2c).",
    );
  });

  it("installs with python where python3 has no pip", async () => {
    answer({
      "python -m pip": "pip 24.0",
      [`python ${SCRIPT}`]: ID_2_47_0,
    });

    expect(await getFilterRepo("2.47.0", "work")).toEqual({
      command: "python",
      args: [SCRIPT],
    });
    expect(core.info).toHaveBeenCalledWith(
      "Installing git-filter-repo 2.47.0 from PyPI (on PATH: none)...",
    );
  });

  it("says what is missing when there is no pip", async () => {
    answer({});

    await expect(getFilterRepo("2.47.0", "work")).rejects.toThrow(
      "Installing git-filter-repo needs Python 3 with pip",
    );
  });

  it("rejects an installed script that is not the requested release", async () => {
    answer({
      "python3 -m pip": "pip 24.0",
      [`python3 ${SCRIPT}`]: ID_2_38_0,
    });

    await expect(getFilterRepo("2.47.0", "work")).rejects.toThrow(
      'The installed git-filter-repo 2.47.0 reports "ae71fad1d03f" as its version, not "a40bce548d2c".',
    );
  });

  it.each(["2.46.0", "latest", "constructor"])(
    "runs nothing for the unknown version %s",
    async (version) => {
      await expect(getFilterRepo(version, "work")).rejects.toThrow(
        `Unknown git-filter-repo version "${version}". Known versions: 2.24.0, 2.25.0, 2.26.0, 2.27.0, 2.27.1, 2.28.0, 2.29.0, 2.32.0, 2.33.0, 2.34.0, 2.38.0, 2.45.0, 2.47.0.`,
      );
      expect(getExecOutput).not.toHaveBeenCalled();
    },
  );
});
