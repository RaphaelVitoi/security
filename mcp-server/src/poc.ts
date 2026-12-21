/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { exec, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { POC_DIR, PATH_TRAVERSAL_TEMP_FILE } from './constants.js';

const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);

export interface PocDependencies {
  fs: typeof fs;
  path: typeof path;
  execAsync: typeof execAsync;
  execFileAsync: typeof execFileAsync;
}

const DEFAULT_POC_DEPS: PocDependencies = {
  fs,
  path,
  execAsync,
  execFileAsync,
};

export interface RunPocResult {
  stdout: string;
  stderr: string;
  error?: string;
  isSecurityError?: boolean;
}

async function pathExists(p: string, deps: PocDependencies): Promise<boolean> {
  return deps.fs.access(p).then(() => true).catch(() => false);
}

async function createVenv(venvDir: string, deps: PocDependencies, systemSitePackages = false): Promise<void> {
  const args = systemSitePackages
    ? ['-m', 'venv', '--system-site-packages', venvDir]
    : ['-m', 'venv', venvDir];
  try {
    await deps.execFileAsync('python3', args);
  } catch {
    await deps.execFileAsync('python', args);
  }
}

async function preparePythonCommand(
  filePath: string,
  pocDir: string,
  deps: PocDependencies
): Promise<{ runCmd: string; runArgs: string[] }> {
  const venvDir = deps.path.join(pocDir, '.venv');
  const pythonBin = process.platform === 'win32'
    ? deps.path.join(venvDir, 'Scripts', 'python.exe')
    : deps.path.join(venvDir, 'bin', 'python');

  if (!(await pathExists(pythonBin, deps))) {
    await createVenv(venvDir, deps);
  }

  const projectRoot = process.cwd();
  const hasProjectPyproject = await pathExists(deps.path.join(projectRoot, 'pyproject.toml'), deps);
  const hasProjectRequirements = await pathExists(deps.path.join(projectRoot, 'requirements.txt'), deps);

  if (hasProjectPyproject) {
    await deps.execFileAsync(pythonBin, ['-m', 'pip', 'install', '-e', projectRoot]).catch(() => {});
  } else if (hasProjectRequirements) {
    await deps
      .execFileAsync(pythonBin, ['-m', 'pip', 'install', '-r', deps.path.join(projectRoot, 'requirements.txt')])
      .catch(() => {});
  }

  if (await pathExists(deps.path.join(pocDir, 'pyproject.toml'), deps)) {
    await deps.execFileAsync(pythonBin, ['-m', 'pip', 'install', '.'], { cwd: pocDir }).catch(() => {});
  }
  if (await pathExists(deps.path.join(pocDir, 'requirements.txt'), deps)) {
    await deps.execFileAsync(pythonBin, ['-m', 'pip', 'install', '-r', 'requirements.txt'], { cwd: pocDir }).catch(() => {});
  }

  return { runCmd: pythonBin, runArgs: [filePath] };
}

async function prepareCommand(
  filePath: string,
  pocDir: string,
  deps: PocDependencies
): Promise<{ runCmd: string; runArgs: string[] }> {
  const ext = deps.path.extname(filePath).toLowerCase();

  if (ext === '.py') {
    return preparePythonCommand(filePath, pocDir, deps);
  }
  if (ext === '.go') {
    const hasGoMod = await pathExists(deps.path.join(pocDir, 'go.mod'), deps);
    if (!hasGoMod) {
      await deps.execFileAsync('go', ['mod', 'init', 'poc'], { cwd: pocDir }).catch(() => {});
    }
    try {
      await deps.execFileAsync('go', ['mod', 'tidy'], { cwd: pocDir });
    } catch {
      // Ignore errors from install step, as it might fail if no dependency configuration file exists,
      // but we still want to attempt running the PoC.
    }
    return { runCmd: 'go', runArgs: ['run', filePath] };
  }
  if (ext === '.ts') {
    return { runCmd: 'npx', runArgs: ['ts-node', filePath] };
  }
  return { runCmd: 'node', runArgs: [filePath] };
}

async function executeWithPythonRetry(
  runCmd: string,
  runArgs: string[],
  execOptions: any,
  ext: string,
  pocDir: string,
  deps: PocDependencies
): Promise<{ stdout: string; stderr: string }> {
  try {
    return (await deps.execFileAsync(runCmd, runArgs, execOptions)) as unknown as { stdout: string; stderr: string };
  } catch (error: any) {
    const errorMessage = error.message || '';
    const errorOutput = (error.stdout || '') + (error.stderr || '');

    // If running a Python script in a venv fails due to missing modules,
    // enable system site packages for the venv and retry once.
    if (ext === '.py' && (errorMessage.includes('ModuleNotFoundError') || errorOutput.includes('ModuleNotFoundError'))) {
      const venvDir = deps.path.join(pocDir, '.venv');
      await createVenv(venvDir, deps, true);
      return (await deps.execFileAsync(runCmd, runArgs, execOptions)) as unknown as { stdout: string; stderr: string };
    }
    throw error;
  }
}

async function cleanupPathTraversalTemp(deps: PocDependencies): Promise<void> {
  const tempFilePath = deps.path.join(process.cwd(), PATH_TRAVERSAL_TEMP_FILE);
  try {
    await deps.fs.access(tempFilePath);
    await deps.fs.unlink(tempFilePath);
  } catch {
    // Ignore if file doesn't exist or can't be deleted
  }
}

export async function runPoc(
  {
    filePath,
  }: {
    filePath: string;
  },
  dependencies: PocDependencies = DEFAULT_POC_DEPS
): Promise<RunPocResult> {
  try {
    const pocFileName = dependencies.path.basename(filePath);

    // Validate BEFORE any filesystem write: confine to safe PoC directory (including symlink resolution)
    const lexicalFilePath = dependencies.path.resolve(filePath);
    const lexicalSafePocDir = dependencies.path.resolve(process.cwd(), POC_DIR);
    if (!lexicalFilePath.startsWith(lexicalSafePocDir + dependencies.path.sep)) {
      return {
        stdout: '',
        stderr: '',
        error: `Security Error: PoC execution is restricted to files within '${lexicalSafePocDir}'. Attempted to access '${lexicalFilePath}'.`,
        isSecurityError: true,
      };
    }

    let safePocDir = lexicalSafePocDir;
    let resolvedFilePath = lexicalFilePath;
    if (typeof dependencies.fs.realpath === 'function') {
      try {
        safePocDir = await dependencies.fs.realpath(lexicalSafePocDir);
        resolvedFilePath = await dependencies.fs.realpath(lexicalFilePath);
      } catch {
        return {
          stdout: '',
          stderr: '',
          error: `Security Error: Unable to resolve canonical PoC path for '${lexicalFilePath}'.`,
          isSecurityError: true,
        };
      }
      if (!resolvedFilePath.startsWith(safePocDir + dependencies.path.sep)) {
        return {
          stdout: '',
          stderr: '',
          error: `Security Error: PoC execution is restricted to files within '${safePocDir}'. Attempted to access '${resolvedFilePath}'.`,
          isSecurityError: true,
        };
      }
    }

    const pocDir = dependencies.path.dirname(resolvedFilePath);

    // Only write the path traversal temp file AFTER path confinement passes.
    if (pocFileName.includes('path_traversal')) {
      const tempFilePath = dependencies.path.join(process.cwd(), PATH_TRAVERSAL_TEMP_FILE);
      await dependencies.fs.writeFile(tempFilePath, 'This is a path traversal test file to verify the vulnerability.');
    }

    const ext = dependencies.path.extname(resolvedFilePath).toLowerCase();
    const { runCmd, runArgs } = await prepareCommand(resolvedFilePath, pocDir, dependencies);

    const execOptions: any = { cwd: pocDir };
    if (runCmd === 'npx') {
      execOptions.env = {
        ...process.env,
        npm_config_cache: dependencies.path.join(pocDir, '.npx_cache'),
      };
    }

    const { stdout, stderr } = await executeWithPythonRetry(
      runCmd,
      runArgs,
      execOptions,
      ext,
      pocDir,
      dependencies
    );

    return { stdout, stderr };
  } catch (error) {
    let errorMessage = 'An unknown error occurred.';
    let stdout = '';
    let stderr = '';

    if (error instanceof Error) {
      errorMessage = error.message;
      // Capture stdout/stderr from the error object if available (execFile throws with these)
      stdout = (error as any).stdout || '';
      stderr = (error as any).stderr || '';
    }

    return {
      error: errorMessage,
      stdout,
      stderr,
    };
  } finally {
    await cleanupPathTraversalTemp(dependencies);
  }
}
