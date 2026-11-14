/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { promises as fs } from 'node:fs';
import path from 'node:path';

export interface SecurityDependencies {
  fs: typeof fs;
  path: typeof path;
}

const DEFAULT_SECURITY_DEPS: SecurityDependencies = { fs, path };

function buildLineIndex(lines: string[]): Map<string, number[]> {
  const lineToNumbers = new Map<string, number[]>();
  for (let i = 0; i < lines.length; i++) {
    const trimmedLine = lines[i].trim();
    const existing = lineToNumbers.get(trimmedLine);
    if (existing) {
      existing.push(i + 1);
    } else {
      lineToNumbers.set(trimmedLine, [i + 1]);
    }
  }
  return lineToNumbers;
}

function matchesAtLine(
  lines: string[],
  snippetLines: string[],
  potentialStartLine: number
): boolean {
  for (let j = 1; j < snippetLines.length; j++) {
    const fileLineIndex = potentialStartLine - 1 + j;
    if (
      fileLineIndex >= lines.length ||
      lines[fileLineIndex].trim() !== snippetLines[j].trim()
    ) {
      return false;
    }
  }
  return true;
}

function findMatchingSpan(
  lines: string[],
  snippetLines: string[]
): { startLine: number; endLine: number } | null {
  const lineToNumbers = buildLineIndex(lines);
  const candidates = lineToNumbers.get(snippetLines[0].trim());
  if (!candidates) {
    return null;
  }

  for (const potentialStartLine of candidates) {
    if (matchesAtLine(lines, snippetLines, potentialStartLine)) {
      return {
        startLine: potentialStartLine,
        endLine: potentialStartLine + snippetLines.length - 1,
      };
    }
  }
  return null;
}

export async function findLineNumbers(
  {
    filePath,
    snippet,
  }: {
    filePath: string;
    snippet: string;
  },
  dependencies: SecurityDependencies = DEFAULT_SECURITY_DEPS
): Promise<CallToolResult> {
  try {
    const CWD = process.cwd();
    const safeFilePath = await dependencies.fs.realpath(
      dependencies.path.resolve(CWD, filePath)
    );
    if (!safeFilePath.startsWith(CWD + dependencies.path.sep)) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              error: 'File path is outside of the current working directory.',
            }),
          },
        ],
      };
    }
    const content = await dependencies.fs.readFile(safeFilePath, 'utf-8');
    const trimmedSnippet = snippet.trim();

    if (!trimmedSnippet) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ error: 'Snippet is empty.' }),
          },
        ],
      };
    }

    const lines = content.split('\n');
    const snippetLines = trimmedSnippet.split('\n');
    const span = findMatchingSpan(lines, snippetLines);

    if (!span) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ error: 'Snippet was not found.' }),
          },
        ],
      };
    }

    const { startLine, endLine } = span;

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ startLine, endLine }),
        },
      ],
    };
  } catch (error) {
    let errorMessage = 'An unknown error occurred.';
    if (error instanceof Error) {
      errorMessage = error.message;
    }
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ error: errorMessage }),
        },
      ],
    };
  }
}
