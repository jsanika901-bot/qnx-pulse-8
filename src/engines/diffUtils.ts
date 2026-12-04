import { DiagnosticCounts, DiagnosticFinding, DiffLine } from '../types/qnx';

export function computeDiagnosticCounts(findings: DiagnosticFinding[]): DiagnosticCounts {
  let critical = 0;
  let warning = 0;
  let info = 0;

  for (const f of findings) {
    if (f.severity === 'CRITICAL') critical++;
    else if (f.severity === 'WARNING') warning++;
    else info++;
  }

  return {
    critical,
    warning,
    info,
    total: findings.length,
  };
}

export function aggregateCombinedFindings(
  ...findingGroups: DiagnosticFinding[][]
): { findings: DiagnosticFinding[]; counts: DiagnosticCounts } {
  const combined: DiagnosticFinding[] = [];
  const seenIds = new Set<string>();
  const seenKeys = new Set<string>();

  for (const group of findingGroups) {
    for (const f of group) {
      const key = `${f.module}:${f.ruleId}:${f.line ?? 0}:${f.title}`;
      if (seenIds.has(f.id) || seenKeys.has(key)) continue;
      seenIds.add(f.id);
      seenKeys.add(key);
      combined.push(f);
    }
  }

  return {
    findings: combined,
    counts: computeDiagnosticCounts(combined),
  };
}

export function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  const a = beforeText.split(/\r?\n/);
  const b = afterText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Standard LCS DP table for accurate line-by-line before/after diff
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;

  while (i < m && j < n) {
    if (a[i] === b[j]) {
      diff.push({ type: 'context', oldLine: i + 1, newLine: j + 1, content: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: 'removed', oldLine: i + 1, content: a[i] });
      i++;
    } else {
      diff.push({ type: 'added', newLine: j + 1, content: b[j] });
      j++;
    }
  }

  while (i < m) {
    diff.push({ type: 'removed', oldLine: i + 1, content: a[i] });
    i++;
  }

  while (j < n) {
    diff.push({ type: 'added', newLine: j + 1, content: b[j] });
    j++;
  }

  return diff;
}
