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

const MAX_LCS_DP_CELLS = 400_000;

export function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  if (beforeText === afterText) {
    const lines = beforeText.split(/\r?\n/);
    return lines.map((content, idx) => ({
      type: 'context',
      oldLine: idx + 1,
      newLine: idx + 1,
      content,
    }));
  }

  const a = beforeText.split(/\r?\n/);
  const b = afterText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  let prefix = 0;
  while (prefix < m && prefix < n && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < m - prefix &&
    suffix < n - prefix &&
    a[m - 1 - suffix] === b[n - 1 - suffix]
  ) {
    suffix++;
  }

  const diff: DiffLine[] = [];
  for (let p = 0; p < prefix; p++) {
    diff.push({ type: 'context', oldLine: p + 1, newLine: p + 1, content: a[p] });
  }

  const aMidStart = prefix;
  const aMidEnd = m - suffix;
  const bMidStart = prefix;
  const bMidEnd = n - suffix;
  const mMid = aMidEnd - aMidStart;
  const nMid = bMidEnd - bMidStart;

  if (mMid > 0 || nMid > 0) {
    if ((mMid + 1) * (nMid + 1) <= MAX_LCS_DP_CELLS) {
      // Standard LCS DP table for accurate line-by-line before/after diff within bounded memory
      const dp: Int32Array[] = Array.from(
        { length: mMid + 1 },
        () => new Int32Array(nMid + 1)
      );
      for (let i = mMid - 1; i >= 0; i--) {
        for (let j = nMid - 1; j >= 0; j--) {
          if (a[aMidStart + i] === b[bMidStart + j]) {
            dp[i][j] = dp[i + 1][j + 1] + 1;
          } else {
            dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
          }
        }
      }

      let i = 0;
      let j = 0;
      while (i < mMid && j < nMid) {
        if (a[aMidStart + i] === b[bMidStart + j]) {
          diff.push({
            type: 'context',
            oldLine: aMidStart + i + 1,
            newLine: bMidStart + j + 1,
            content: a[aMidStart + i],
          });
          i++;
          j++;
        } else if (dp[i + 1][j] >= dp[i][j + 1]) {
          diff.push({
            type: 'removed',
            oldLine: aMidStart + i + 1,
            content: a[aMidStart + i],
          });
          i++;
        } else {
          diff.push({
            type: 'added',
            newLine: bMidStart + j + 1,
            content: b[bMidStart + j],
          });
          j++;
        }
      }

      while (i < mMid) {
        diff.push({
          type: 'removed',
          oldLine: aMidStart + i + 1,
          content: a[aMidStart + i],
        });
        i++;
      }

      while (j < nMid) {
        diff.push({
          type: 'added',
          newLine: bMidStart + j + 1,
          content: b[bMidStart + j],
        });
        j++;
      }
    } else {
      // Linear-memory greedy lookahead diff fallback for oversized multi-thousand-line inputs
      const LOOKAHEAD = 64;
      let i = 0;
      let j = 0;
      while (i < mMid && j < nMid) {
        if (a[aMidStart + i] === b[bMidStart + j]) {
          diff.push({
            type: 'context',
            oldLine: aMidStart + i + 1,
            newLine: bMidStart + j + 1,
            content: a[aMidStart + i],
          });
          i++;
          j++;
          continue;
        }

        let matchB = -1;
        const bLimit = Math.min(nMid, j + LOOKAHEAD);
        for (let k = j + 1; k < bLimit; k++) {
          if (a[aMidStart + i] === b[bMidStart + k]) {
            matchB = k;
            break;
          }
        }

        let matchA = -1;
        const aLimit = Math.min(mMid, i + LOOKAHEAD);
        for (let k = i + 1; k < aLimit; k++) {
          if (a[aMidStart + k] === b[bMidStart + j]) {
            matchA = k;
            break;
          }
        }

        if (matchB !== -1 && (matchA === -1 || matchB - j <= matchA - i)) {
          while (j < matchB) {
            diff.push({
              type: 'added',
              newLine: bMidStart + j + 1,
              content: b[bMidStart + j],
            });
            j++;
          }
        } else if (matchA !== -1) {
          while (i < matchA) {
            diff.push({
              type: 'removed',
              oldLine: aMidStart + i + 1,
              content: a[aMidStart + i],
            });
            i++;
          }
        } else {
          diff.push({
            type: 'removed',
            oldLine: aMidStart + i + 1,
            content: a[aMidStart + i],
          });
          diff.push({
            type: 'added',
            newLine: bMidStart + j + 1,
            content: b[bMidStart + j],
          });
          i++;
          j++;
        }
      }

      while (i < mMid) {
        diff.push({
          type: 'removed',
          oldLine: aMidStart + i + 1,
          content: a[aMidStart + i],
        });
        i++;
      }

      while (j < nMid) {
        diff.push({
          type: 'added',
          newLine: bMidStart + j + 1,
          content: b[bMidStart + j],
        });
        j++;
      }
    }
  }

  for (let s = suffix - 1; s >= 0; s--) {
    diff.push({
      type: 'context',
      oldLine: m - s,
      newLine: n - s,
      content: a[m - 1 - s],
    });
  }

  return diff;
}
