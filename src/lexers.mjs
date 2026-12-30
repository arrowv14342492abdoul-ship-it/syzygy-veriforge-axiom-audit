/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Stateful 1:1 Line-Preserving Comment & String Lexers for:
 *   - Lean 4 (arbitrarily nested `/- ... -/`, doc comments `/-- ... -/`, `-- ...`, strings `"..."`)
 *   - Verus / Rust (arbitrarily nested Rust block comments, `// ...`, strings `"..."`, raw strings `r#"..."#`)
 *   - Coq (arbitrarily nested `(* ... *)`, strings `"..."` with `""` escapes)
 *   - TLA+ (arbitrarily nested `(* ... *)`, `\* ...`, strings `"..."`)
 *
 * Every stripped character outside `\n` is replaced with a single ASCII space (`' '`) so
 * downstream regex/token scanners preserve exact 1-indexed line & column positions with
 * ZERO false positives inside comments or string literals.
 */

export function detectFormalLanguage(fileLabel = '') {
  const lower = String(fileLabel || '').toLowerCase();
  if (lower.endsWith('.lean')) return 'lean4';
  if (lower.endsWith('.rs')) return 'verus';
  if (lower.endsWith('.v')) return 'coq';
  if (lower.endsWith('.tla')) return 'tla';
  if (lower.endsWith('.axioms.txt') || lower.endsWith('.txt')) return 'axioms_report';
  return 'auto';
}

function blankChar(ch) {
  return ch === '\n' ? '\n' : ' ';
}

/**
 * Strips Lean 4 comments (`--` line comments and arbitrarily nested `/- ... -/` block/doc comments)
 * and string/char literals while preserving exact `\n` offsets.
 */
export function stripLean4CommentsAndStrings(src) {
  const s = String(src ?? '');
  const len = s.length;
  const out = new Array(len);
  let i = 0;
  let blockDepth = 0;
  let inLineComment = false;
  let inString = false;

  while (i < len) {
    const ch = s[i];
    const next = i + 1 < len ? s[i + 1] : '';

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out[i] = '\n';
      } else {
        out[i] = ' ';
      }
      i += 1;
      continue;
    }

    if (blockDepth > 0) {
      if (ch === '/' && next === '-') {
        blockDepth += 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      if (ch === '-' && next === '/') {
        blockDepth -= 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (inString) {
      if (ch === '\\' && i + 1 < len) {
        out[i] = ' ';
        out[i + 1] = blankChar(s[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out[i] = ' ';
        i += 1;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    // Start of Lean 4 line comment `--`
    if (ch === '-' && next === '-') {
      inLineComment = true;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    // Start of Lean 4 nested block/doc comment `/-`, `/--`, `/-!`
    if (ch === '/' && next === '-') {
      blockDepth = 1;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    // Start of string literal `"..."`
    if (ch === '"') {
      inString = true;
      out[i] = ' ';
      i += 1;
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

/**
 * Strips Rust / Verus comments (`//`, arbitrarily nested block comments) and normal/raw strings (`r#"..."#`).
 */
export function stripRustVerusCommentsAndStrings(src) {
  const s = String(src ?? '');
  const len = s.length;
  const out = new Array(len);
  let i = 0;
  let blockDepth = 0;
  let inLineComment = false;
  let inString = false;
  let rawHashCount = -1;

  while (i < len) {
    const ch = s[i];
    const next = i + 1 < len ? s[i + 1] : '';

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out[i] = '\n';
      } else {
        out[i] = ' ';
      }
      i += 1;
      continue;
    }

    if (blockDepth > 0) {
      if (ch === '/' && next === '*') {
        blockDepth += 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      if (ch === '*' && next === '/') {
        blockDepth -= 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (rawHashCount >= 0) {
      if (ch === '"') {
        let hashes = 0;
        while (hashes < rawHashCount && i + 1 + hashes < len && s[i + 1 + hashes] === '#') {
          hashes += 1;
        }
        if (hashes === rawHashCount) {
          for (let k = 0; k <= rawHashCount; k += 1) out[i + k] = ' ';
          i += rawHashCount + 1;
          rawHashCount = -1;
          continue;
        }
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (inString) {
      if (ch === '\\' && i + 1 < len) {
        out[i] = ' ';
        out[i + 1] = blankChar(s[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out[i] = ' ';
        i += 1;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (ch === '/' && next === '*') {
      blockDepth = 1;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    // Raw string `r"..."`, `r#"..."#`, `br#"..."#`
    if (ch === 'r' || (ch === 'b' && next === 'r')) {
      const prev = i > 0 ? s[i - 1] : '';
      if (!/[A-Za-z0-9_]/.test(prev)) {
        let j = ch === 'b' ? i + 2 : i + 1;
        let hashes = 0;
        while (j < len && s[j] === '#') {
          hashes += 1;
          j += 1;
        }
        if (j < len && s[j] === '"') {
          for (let k = i; k <= j; k += 1) out[k] = ' ';
          i = j + 1;
          rawHashCount = hashes;
          continue;
        }
      }
    }

    if (ch === '"') {
      inString = true;
      out[i] = ' ';
      i += 1;
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

/**
 * Strips Coq comments (arbitrarily nested `(* ... *)`) and string literals (`"..."` with `""` escapes).
 */
export function stripCoqCommentsAndStrings(src) {
  const s = String(src ?? '');
  const len = s.length;
  const out = new Array(len);
  let i = 0;
  let blockDepth = 0;
  let inString = false;

  while (i < len) {
    const ch = s[i];
    const next = i + 1 < len ? s[i + 1] : '';

    if (blockDepth > 0) {
      if (ch === '(' && next === '*') {
        blockDepth += 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      if (ch === '*' && next === ')') {
        blockDepth -= 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (inString) {
      if (ch === '"' && next === '"') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out[i] = ' ';
        i += 1;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (ch === '(' && next === '*') {
      blockDepth = 1;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out[i] = ' ';
      i += 1;
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

/**
 * Strips TLA+ comments (`\* ...` line comments and arbitrarily nested `(* ... *)` block comments)
 * and string literals `"..."`.
 */
export function stripTlaCommentsAndStrings(src) {
  const s = String(src ?? '');
  const len = s.length;
  const out = new Array(len);
  let i = 0;
  let blockDepth = 0;
  let inLineComment = false;
  let inString = false;

  while (i < len) {
    const ch = s[i];
    const next = i + 1 < len ? s[i + 1] : '';

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out[i] = '\n';
      } else {
        out[i] = ' ';
      }
      i += 1;
      continue;
    }

    if (blockDepth > 0) {
      if (ch === '(' && next === '*') {
        blockDepth += 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      if (ch === '*' && next === ')') {
        blockDepth -= 1;
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (inString) {
      if (ch === '\\' && i + 1 < len) {
        out[i] = ' ';
        out[i + 1] = blankChar(s[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out[i] = ' ';
        i += 1;
        continue;
      }
      out[i] = blankChar(ch);
      i += 1;
      continue;
    }

    if (ch === '\\' && next === '*') {
      inLineComment = true;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (ch === '(' && next === '*') {
      blockDepth = 1;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out[i] = ' ';
      i += 1;
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

/**
 * Strips comments & strings according to detected language. In `'auto'` mode (inline text without
 * extension), runs Lean 4 + Rust comment stripping so mixed Lean/Verus fixtures keep zero FP.
 */
export function stripCommentsAndStringsForLanguage(src, language) {
  switch (language) {
    case 'lean4':
      return stripLean4CommentsAndStrings(src);
    case 'verus':
      return stripRustVerusCommentsAndStrings(src);
    case 'coq':
      return stripCoqCommentsAndStrings(src);
    case 'tla':
      return stripTlaCommentsAndStrings(src);
    case 'axioms_report':
      return String(src ?? '');
    default:
      return stripRustVerusCommentsAndStrings(stripLean4CommentsAndStrings(src));
  }
}
