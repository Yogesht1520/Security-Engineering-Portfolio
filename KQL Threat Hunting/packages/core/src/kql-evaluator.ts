/**
 * Limited In-Memory KQL Test Interpreter for Synthetic Detection Validation.
 * 
 * Provides lightweight local tabular execution of supported KQL pipeline operators
 * (where, extend, summarize, project, sort, serialize, prev, join, partition by, mv-expand)
 * for fast synthetic attack and baseline testing. It is an approximation for local
 * verification—use `@kusto/language-service-next` for syntax/semantic checking and a
 * real Kusto engine (`kustainer-linux`) for authoritative execution validation.
 */

export interface KqlExecutionContext {
  datasets: Map<string, Record<string, any>[]>;
  params: Map<string, any>;
  subqueries: Map<string, Record<string, any>[]>;
  referenceNowMs: number;
}

export interface EvaluateKqlOptions {
  now?: Date | string;
}

function computeReferenceNowMs(datasets: Map<string, Record<string, any>[]>, nowOpt?: Date | string): number {
  if (nowOpt !== undefined) {
    const parsed = new Date(nowOpt).getTime();
    if (!isNaN(parsed)) return parsed;
  }

  let maxTs = -Infinity;
  for (const rows of datasets.values()) {
    for (const row of rows) {
      const rawTs = row.Timestamp ?? row.TimeGenerated;
      if (rawTs) {
        const ms = Date.parse(String(rawTs));
        if (!isNaN(ms) && ms > maxTs) {
          maxTs = ms;
        }
      }
    }
  }

  return maxTs > -Infinity ? maxTs : Date.now();
}

export function evaluateKqlQuery(
  queryText: string,
  datasets: Map<string, Record<string, any>[]>,
  options?: EvaluateKqlOptions
): Record<string, any>[] {
  const context: KqlExecutionContext = {
    datasets,
    params: new Map<string, any>(),
    subqueries: new Map<string, Record<string, any>[]>(),
    referenceNowMs: computeReferenceNowMs(datasets, options?.now)
  };

  // 1. Strip single-line comments (only outside string literals so URLs like https:// are preserved)
  const cleanText = stripKqlComments(queryText);

  // 2. Parse let statements
  const letRegex = /let\s+([A-Za-z0-9_]+)\s*=\s*([^;]+);/g;
  let match: RegExpExecArray | null;
  let lastLetIndex = 0;

  while ((match = letRegex.exec(cleanText)) !== null) {
    const varName = match[1];
    const rawVal = match[2].trim();
    lastLetIndex = letRegex.lastIndex;

    // Check if it's a tabular subquery: let TableX = TableName | ...
    if (datasets.has(rawVal.split('|')[0].trim()) || rawVal.includes('|')) {
      const subRows = executePipeline(rawVal, context);
      context.subqueries.set(varName, subRows);
    } else {
      context.params.set(varName, parseScalarLiteral(rawVal, context));
    }
  }

  // 3. Extract the primary query text after all `let` statements
  const primaryQueryText = cleanText.slice(lastLetIndex).trim();
  if (!primaryQueryText) {
    return [];
  }

  // 4. Execute primary pipeline
  return executePipeline(primaryQueryText, context);
}

function parseScalarLiteral(raw: string, ctx: KqlExecutionContext): any {
  const s = raw.trim();

  // dynamic([...])
  if (s.startsWith('dynamic(') && s.endsWith(')')) {
    const inner = s.slice(8, -1).trim();
    try {
      return JSON.parse(inner);
    } catch {
      const cleaned = inner.replace(/^\[/, '').replace(/\]$/, '');
      return cleaned.split(',').map(item => item.trim().replace(/^["']/, '').replace(/["']$/, ''));
    }
  }

  // Duration: 24h, 30m, 7d, 10s
  const durMatch = s.match(/^(\d+(?:\.\d+)?)(d|h|m|s)$/);
  if (durMatch) {
    const num = parseFloat(durMatch[1]);
    const unit = durMatch[2];
    const multipliers: Record<string, number> = {
      s: 1000,
      m: 60 * 1000,
      h: 3600 * 1000,
      d: 86400 * 1000
    };
    return num * (multipliers[unit] || 1000);
  }

  // Numbers
  if (!isNaN(Number(s))) {
    return Number(s);
  }

  // Booleans
  if (s === 'true') return true;
  if (s === 'false') return false;

  // Strings
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }

  return s;
}

function executePipeline(pipelineText: string, ctx: KqlExecutionContext): Record<string, any>[] {
  const stages = splitByTopLevelPipes(pipelineText);
  if (stages.length === 0) return [];

  const sourceName = stages[0].trim();
  let rows: Record<string, any>[] = [];

  if (ctx.datasets.has(sourceName)) {
    rows = JSON.parse(JSON.stringify(ctx.datasets.get(sourceName) || []));
  } else if (ctx.subqueries.has(sourceName)) {
    rows = JSON.parse(JSON.stringify(ctx.subqueries.get(sourceName) || []));
  } else {
    return [];
  }

  let isSerialized = false;

  for (let i = 1; i < stages.length; i++) {
    const stage = stages[i].trim();
    const firstWord = stage.split(/\s+/)[0].toLowerCase();
    const rest = stage.slice(firstWord.length).trim();

    if (firstWord === 'where') {
      rows = evaluateWhere(rows, rest, ctx);
    } else if (firstWord === 'extend') {
      rows = evaluateExtend(rows, rest, ctx, isSerialized);
    } else if (firstWord === 'project') {
      rows = evaluateProject(rows, rest, ctx);
    } else if (firstWord === 'summarize') {
      rows = evaluateSummarize(rows, rest, ctx);
      isSerialized = false;
    } else if (firstWord === 'sort' || firstWord === 'order') {
      rows = evaluateSort(rows, rest);
    } else if (firstWord === 'serialize') {
      isSerialized = true;
    } else if (firstWord === 'partition') {
      rows = evaluatePartition(rows, rest, ctx);
    } else if (firstWord === 'join') {
      rows = evaluateJoin(rows, rest, ctx);
    } else if (firstWord === 'mv-expand') {
      rows = evaluateMvExpand(rows, rest);
    } else {
      throw new Error(`Unsupported KQL pipeline operator: '${firstWord}'`);
    }
  }

  return rows;
}

function splitByTopLevelPipes(input: string): string[] {
  const parts: string[] = [];
  let current = '';
  let parenDepth = 0;
  let inQuote = false;
  let isVerbatim = false;
  let quoteChar = '';

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (!inQuote) {
      if (char === '@' && (input[i + 1] === '"' || input[i + 1] === "'")) {
        inQuote = true;
        isVerbatim = true;
        quoteChar = input[i + 1];
        current += char + quoteChar;
        i++;
        continue;
      } else if (char === '"' || char === "'") {
        inQuote = true;
        isVerbatim = false;
        quoteChar = char;
      }
    } else {
      if (char === quoteChar) {
        if (isVerbatim) {
          inQuote = false;
          isVerbatim = false;
        } else if (input[i - 1] !== '\\') {
          inQuote = false;
        }
      }
    }

    if (!inQuote) {
      if (char === '(' || char === '[' || char === '{') {
        parenDepth++;
      } else if (char === ')' || char === ']' || char === '}') {
        parenDepth--;
      } else if (char === '|' && parenDepth === 0) {
        parts.push(current);
        current = '';
        continue;
      }
    }

    current += char;
  }

  if (current.trim()) {
    parts.push(current);
  }

  return parts;
}

function stripOuterParens(input: string): string {
  let s = input.trim();
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let match = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === '(') depth++;
      else if (s[i] === ')') depth--;
      if (depth === 0) {
        match = false;
        break;
      }
    }
    if (match) {
      s = s.slice(1, -1).trim();
    } else {
      break;
    }
  }
  return s;
}

function splitTopLevelBoolean(input: string, keyword: 'or' | 'and'): string[] {
  const parts: string[] = [];
  let current = '';
  let parenDepth = 0;
  let inQuote = false;
  let isVerbatim = false;
  let quoteChar = '';
  const token = ` ${keyword} `;

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (!inQuote) {
      if (char === '@' && (input[i + 1] === '"' || input[i + 1] === "'")) {
        inQuote = true;
        isVerbatim = true;
        quoteChar = input[i + 1];
        current += char + quoteChar;
        i++;
        continue;
      } else if (char === '"' || char === "'") {
        inQuote = true;
        isVerbatim = false;
        quoteChar = char;
      }
    } else {
      if (char === quoteChar) {
        if (isVerbatim) {
          inQuote = false;
          isVerbatim = false;
        } else if (input[i - 1] !== '\\') {
          inQuote = false;
        }
      }
    }

    if (!inQuote) {
      if (char === '(' || char === '[' || char === '{') {
        parenDepth++;
      } else if (char === ')' || char === ']' || char === '}') {
        parenDepth--;
      } else if (parenDepth === 0) {
        if (input.slice(i, i + token.length).toLowerCase() === token) {
          parts.push(current.trim());
          current = '';
          i += token.length - 1;
          continue;
        }
      }
    }

    current += char;
  }

  if (current.trim()) {
    parts.push(current.trim());
  }

  return parts.length > 1 ? parts : [];
}

function splitTopLevelOperator(input: string, op: string): string[] {
  const parts: string[] = [];
  let current = '';
  let parenDepth = 0;
  let inQuote = false;
  let isVerbatim = false;
  let quoteChar = '';
  const token = ` ${op.trim()} `;

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (!inQuote) {
      if (char === '@' && (input[i + 1] === '"' || input[i + 1] === "'")) {
        inQuote = true;
        isVerbatim = true;
        quoteChar = input[i + 1];
        current += char + quoteChar;
        i++;
        continue;
      } else if (char === '"' || char === "'") {
        inQuote = true;
        isVerbatim = false;
        quoteChar = char;
      }
    } else {
      if (char === quoteChar) {
        if (isVerbatim) {
          inQuote = false;
          isVerbatim = false;
        } else if (input[i - 1] !== '\\') {
          inQuote = false;
        }
      }
    }

    if (!inQuote) {
      if (char === '(' || char === '[' || char === '{') {
        parenDepth++;
      } else if (char === ')' || char === ']' || char === '}') {
        parenDepth--;
      } else if (parenDepth === 0) {
        if (input.slice(i, i + token.length) === token) {
          parts.push(current.trim());
          current = '';
          i += token.length - 1;
          continue;
        }
      }
    }

    current += char;
  }

  if (current.trim()) {
    parts.push(current.trim());
  }

  return parts.length > 1 ? parts : [];
}

function evaluateWhere(rows: Record<string, any>[], condition: string, ctx: KqlExecutionContext): Record<string, any>[] {
  return rows.filter(row => evaluateCondition(condition, row, ctx));
}

function evaluateCondition(cond: string, row: Record<string, any>, ctx: KqlExecutionContext): boolean {
  const stripped = stripOuterParens(cond);

  // 1. Top-level 'or' (lowest precedence in boolean logic)
  const orParts = splitTopLevelBoolean(stripped, 'or');
  if (orParts.length > 1) {
    return orParts.some(part => evaluateCondition(part, row, ctx));
  }

  // 2. Top-level 'and'
  const andParts = splitTopLevelBoolean(stripped, 'and');
  if (andParts.length > 1) {
    return andParts.every(part => evaluateCondition(part, row, ctx));
  }

  const s = stripped.trim();

  // 3. not(...)
  if (s.startsWith('not(') && s.endsWith(')')) {
    return !evaluateCondition(s.slice(4, -1).trim(), row, ctx);
  }

  // 5. isnotempty(col)
  const isNotEmptyMatch = s.match(/^isnotempty\((.+)\)$/);
  if (isNotEmptyMatch) {
    const val = getFieldValue(row, isNotEmptyMatch[1].trim());
    return val !== undefined && val !== null && String(val).trim() !== '';
  }

  // 6. isempty(col)
  const isEmptyMatch = s.match(/^isempty\((.+)\)$/);
  if (isEmptyMatch) {
    const val = getFieldValue(row, isEmptyMatch[1].trim());
    return val === undefined || val === null || String(val).trim() === '';
  }

  // 7. isnotnull(col)
  const isNotNullMatch = s.match(/^isnotnull\((.+)\)$/);
  if (isNotNullMatch) {
    const val = getFieldValue(row, isNotNullMatch[1].trim());
    return val !== undefined && val !== null;
  }

  // 8. isnull(col)
  const isNullMatch = s.match(/^isnull\((.+)\)$/);
  if (isNullMatch) {
    const val = getFieldValue(row, isNullMatch[1].trim());
    return val === undefined || val === null;
  }

  // 9. ipv4_is_private(IP)
  const isPrivateMatch = s.match(/^ipv4_is_private\((.+)\)$/);
  if (isPrivateMatch) {
    const ip = String(getFieldValue(row, isPrivateMatch[1].trim()) || '');
    return isPrivateIp(ip);
  }

  // 10. set_has_element(set, elem)
  const setHasMatch = s.match(/^set_has_element\((.+?),\s*(.+?)\)$/);
  if (setHasMatch) {
    const setVal = evaluateScalarExpression(setHasMatch[1].trim(), row, ctx);
    const elemVal = evaluateScalarExpression(setHasMatch[2].trim(), row, ctx);
    if (Array.isArray(setVal)) {
      const targetStr = String(elemVal).toLowerCase();
      return setVal.some(item => String(item).toLowerCase() === targetStr);
    }
    return false;
  }

  // 11. has_all (Kusto whole-term matching)
  if (s.includes(' has_all ')) {
    const [left, right] = s.split(' has_all ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '');
    const list = resolveList(right, ctx);
    return list.every(item => kustoHasTerm(val, String(item)));
  }

  // 12. has_any (Kusto whole-term matching)
  if (s.includes(' has_any ')) {
    const [left, right] = s.split(' has_any ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '');
    const list = resolveList(right, ctx);
    return list.some(item => kustoHasTerm(val, String(item)));
  }

  // 13. !has / has (Kusto whole-term matching) and !contains / contains (substring)
  if (s.includes(' !has ')) {
    const [left, right] = s.split(' !has ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '');
    return !kustoHasTerm(val, unquote(right));
  }
  if (s.includes(' has ')) {
    const [left, right] = s.split(' has ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '');
    return kustoHasTerm(val, unquote(right));
  }
  if (s.includes(' !contains ')) {
    const [left, right] = s.split(' !contains ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '').toLowerCase();
    return !val.includes(unquote(right).toLowerCase());
  }
  if (s.includes(' contains ')) {
    const [left, right] = s.split(' contains ').map(x => x.trim());
    const val = String(getFieldValue(row, left) ?? '').toLowerCase();
    return val.includes(unquote(right).toLowerCase());
  }

  // 14. matches regex
  if (s.includes(' matches regex ')) {
    const [left, right] = s.split(' matches regex ').map(x => x.trim());
    const val = String(getFieldValue(row, left) || '');
    let pattern = right.replace(/^@/, '');
    pattern = unquote(pattern);
    try {
      let flags = '';
      if (pattern.startsWith('(?i)')) {
        flags += 'i';
        pattern = pattern.slice(4);
      }
      const re = new RegExp(pattern, flags);
      return re.test(val);
    } catch {
      return false;
    }
  }

  // 15. endswith / startswith
  if (s.includes(' endswith ')) {
    const [left, right] = s.split(' endswith ').map(x => x.trim());
    return String(getFieldValue(row, left) || '').toLowerCase().endsWith(unquote(right).toLowerCase());
  }
  if (s.includes(' startswith ')) {
    const [left, right] = s.split(' startswith ').map(x => x.trim());
    return String(getFieldValue(row, left) || '').toLowerCase().startsWith(unquote(right).toLowerCase());
  }

  // 16. between (low .. high)
  const betweenMatch = s.match(/^(.+?)\s+between\s*\(\s*(.+?)\s*\.\.\s*(.+?)\s*\)$/);
  if (betweenMatch) {
    const target = evaluateScalarExpression(betweenMatch[1].trim(), row, ctx);
    const low = evaluateScalarExpression(betweenMatch[2].trim(), row, ctx);
    const high = evaluateScalarExpression(betweenMatch[3].trim(), row, ctx);

    if (target === null || target === undefined || target === '') return false;

    const targetDate = Date.parse(String(target));
    const lowDate = Date.parse(String(low));
    const highDate = Date.parse(String(high));

    if (!isNaN(targetDate) && !isNaN(lowDate) && !isNaN(highDate)) {
      return targetDate >= lowDate && targetDate <= highDate;
    }

    const tNum = Number(target);
    const lNum = Number(low);
    const hNum = Number(high);
    if (!isNaN(tNum) && !isNaN(lNum) && !isNaN(hNum)) {
      return tNum >= lNum && tNum <= hNum;
    }
    return false;
  }

  // 17. in~ / in
  if (s.includes(' in~ ') || s.includes(' in ')) {
    const isCaseInsensitive = s.includes(' in~ ');
    const sep = isCaseInsensitive ? ' in~ ' : ' in ';
    const [left, right] = s.split(sep).map(x => x.trim());
    const val = getFieldValue(row, left);
    const list = resolveList(right, ctx);

    if (isCaseInsensitive) {
      const valStr = String(val).toLowerCase();
      return list.some(item => String(item).toLowerCase() === valStr);
    }
    return list.includes(val);
  }

  // 18. !in~ / !in
  if (s.includes(' !in~ ') || s.includes(' !in ')) {
    const isCaseInsensitive = s.includes(' !in~ ');
    const sep = isCaseInsensitive ? ' !in~ ' : ' !in ';
    const [left, right] = s.split(sep).map(x => x.trim());
    const val = getFieldValue(row, left);
    const list = resolveList(right, ctx);

    if (isCaseInsensitive) {
      const valStr = String(val).toLowerCase();
      return !list.some(item => String(item).toLowerCase() === valStr);
    }
    return !list.includes(val);
  }

  // 19. ==, =~, !=, !~
  if (s.includes(' =~ ')) {
    const [left, right] = s.split(' =~ ').map(x => x.trim());
    const lVal = String(getFieldValue(row, left) ?? evaluateScalarExpression(left, row, ctx) ?? '').toLowerCase();
    const rVal = String(getFieldValue(row, right) ?? evaluateScalarExpression(right, row, ctx) ?? '').toLowerCase();
    return lVal === rVal;
  }
  if (s.includes(' !~ ')) {
    const [left, right] = s.split(' !~ ').map(x => x.trim());
    const lVal = String(getFieldValue(row, left) ?? evaluateScalarExpression(left, row, ctx) ?? '').toLowerCase();
    const rVal = String(getFieldValue(row, right) ?? evaluateScalarExpression(right, row, ctx) ?? '').toLowerCase();
    return lVal !== rVal;
  }
  if (s.includes(' == ')) {
    const [left, right] = s.split(' == ').map(x => x.trim());
    const lVal = String(getFieldValue(row, left) ?? evaluateScalarExpression(left, row, ctx) ?? '');
    const rVal = String(getFieldValue(row, right) ?? evaluateScalarExpression(right, row, ctx) ?? '');
    return lVal === rVal;
  }
  if (s.includes(' != ')) {
    const [left, right] = s.split(' != ').map(x => x.trim());
    const lVal = String(getFieldValue(row, left) ?? evaluateScalarExpression(left, row, ctx) ?? '');
    const rVal = String(getFieldValue(row, right) ?? evaluateScalarExpression(right, row, ctx) ?? '');
    return lVal !== rVal;
  }

  // 20. Comparisons: >=, <=, >, <
  const compMatch = s.match(/^(.+?)\s*(>=|<=|>|<)\s*(.+)$/);
  if (compMatch) {
    const rawLeft = evaluateScalarExpression(compMatch[1].trim(), row, ctx);
    const rawRight = evaluateScalarExpression(compMatch[3].trim(), row, ctx);
    const op = compMatch[2];

    let leftVal = Number(rawLeft);
    let rightVal = Number(rawRight);

    if (isNaN(leftVal) || isNaN(rightVal)) {
      const leftDate = Date.parse(String(rawLeft));
      const rightDate = Date.parse(String(rawRight));
      if (!isNaN(leftDate) && !isNaN(rightDate)) {
        leftVal = leftDate;
        rightVal = rightDate;
      } else {
        return false;
      }
    }

    if (op === '>=') return leftVal >= rightVal;
    if (op === '<=') return leftVal <= rightVal;
    if (op === '>') return leftVal > rightVal;
    if (op === '<') return leftVal < rightVal;
  }

  // Default truthy check
  const val = getFieldValue(row, s) ?? evaluateScalarExpression(s, row, ctx);
  return Boolean(val);
}

function evaluateExtend(
  rows: Record<string, any>[],
  expr: string,
  ctx: KqlExecutionContext,
  isSerialized: boolean
): Record<string, any>[] {
  const assignments = splitByTopLevelCommas(expr);
  let prevRow: Record<string, any> | null = null;
  const result: Record<string, any>[] = [];

  for (let i = 0; i < rows.length; i++) {
    const row = { ...rows[i] };

    for (const assign of assignments) {
      const eqIdx = assign.indexOf('=');
      if (eqIdx < 0) continue;

      const targetCol = assign.slice(0, eqIdx).trim();
      const rawRight = assign.slice(eqIdx + 1).trim();

      if (rawRight.startsWith('prev(') && rawRight.endsWith(')')) {
        const srcCol = rawRight.slice(5, -1).trim();
        row[targetCol] = prevRow ? prevRow[srcCol] : null;
      } else {
        row[targetCol] = evaluateScalarExpression(rawRight, row, ctx);
      }
    }

    result.push(row);
    prevRow = row;
  }

  return result;
}

function evaluateScalarExpression(raw: string, row: Record<string, any>, ctx: KqlExecutionContext): any {
  const s = stripOuterParens(raw).trim();

  // real(null) or null
  if (s === 'real(null)' || s === 'null') {
    return null;
  }

  // Binary division `/` outside parens: A / B
  const divParts = splitTopLevelOperator(s, '/');
  if (divParts.length === 2) {
    const left = Number(evaluateScalarExpression(divParts[0], row, ctx));
    const right = Number(evaluateScalarExpression(divParts[1], row, ctx));
    return isNaN(left) || isNaN(right) || right === 0 ? null : left / right;
  }

  // Binary addition `+` outside parens: A + B
  const addParts = splitTopLevelOperator(s, '+');
  if (addParts.length === 2) {
    const left = evaluateScalarExpression(addParts[0], row, ctx);
    const right = evaluateScalarExpression(addParts[1], row, ctx);
    const leftDate = Date.parse(String(left));
    const rightNum = Number(right);
    if (!isNaN(leftDate) && !isNaN(rightNum)) {
      return new Date(leftDate + rightNum).toISOString();
    }
    const num1 = Number(left);
    const num2 = Number(right);
    if (!isNaN(num1) && !isNaN(num2)) {
      return num1 + num2;
    }
    return String(left) + String(right);
  }

  // round(num, decimals)
  const roundMatch = s.match(/^round\((.+?)(?:,\s*(\d+))?\)$/);
  if (roundMatch) {
    const val = Number(evaluateScalarExpression(roundMatch[1].trim(), row, ctx));
    const decimals = roundMatch[2] ? parseInt(roundMatch[2], 10) : 0;
    if (isNaN(val)) return null;
    const factor = Math.pow(10, decimals);
    return Math.round(val * factor) / factor;
  }

  // extract(pattern, group, text)
  if (s.startsWith('extract(') && s.endsWith(')')) {
    const args = splitByTopLevelCommas(s.slice(8, -1));
    if (args.length >= 3) {
      let pattern = args[0].trim().replace(/^@/, '');
      pattern = unquote(pattern);
      const groupIdx = parseInt(args[1].trim(), 10);
      const textVal = String(evaluateScalarExpression(args[2].trim(), row, ctx) || '');
      try {
        const re = new RegExp(pattern);
        const m = textVal.match(re);
        if (m) {
          return m[groupIdx] || m[0];
        }
        return '';
      } catch {
        return '';
      }
    }
  }

  // set_has_element(set, elem)
  const setHasMatch = s.match(/^set_has_element\((.+?),\s*(.+?)\)$/);
  if (setHasMatch) {
    const setVal = evaluateScalarExpression(setHasMatch[1].trim(), row, ctx);
    const elemVal = evaluateScalarExpression(setHasMatch[2].trim(), row, ctx);
    if (Array.isArray(setVal)) {
      const targetStr = String(elemVal).toLowerCase();
      return setVal.some(item => String(item).toLowerCase() === targetStr);
    }
    return false;
  }

  // case(cond1, val1, cond2, val2, ..., defVal)
  if (s.startsWith('case(') && s.endsWith(')')) {
    const inner = s.slice(5, -1).trim();
    const args = splitByTopLevelCommas(inner);
    for (let i = 0; i < args.length - 1; i += 2) {
      const cond = args[i].trim();
      const val = args[i + 1].trim();
      if (evaluateCondition(cond, row, ctx)) {
        return evaluateScalarExpression(val, row, ctx);
      }
    }
    if (args.length % 2 === 1) {
      return evaluateScalarExpression(args[args.length - 1].trim(), row, ctx);
    }
    return null;
  }

  // tostring(...)
  if (s.startsWith('tostring(') && s.endsWith(')')) {
    const inner = s.slice(9, -1).trim();
    const val = evaluateScalarExpression(inner, row, ctx);
    if (val === undefined || val === null) return '';
    return typeof val === 'object' ? JSON.stringify(val) : String(val);
  }

  // tolower(...)
  if (s.startsWith('tolower(') && s.endsWith(')')) {
    const inner = s.slice(8, -1).trim();
    const val = evaluateScalarExpression(inner, row, ctx);
    return String(val || '').toLowerCase();
  }

  // todouble(...)
  if (s.startsWith('todouble(') && s.endsWith(')')) {
    const inner = s.slice(9, -1).trim();
    const val = evaluateScalarExpression(inner, row, ctx);
    const num = parseFloat(val);
    return isNaN(num) ? null : num;
  }

  // split(val, delim)[idx]
  const splitMatch = s.match(/^split\((.+?),\s*(.+?)\)\[(-?\d+)\]$/);
  if (splitMatch) {
    const val = String(evaluateScalarExpression(splitMatch[1], row, ctx) || '');
    const delim = unquote(splitMatch[2]);
    const idx = parseInt(splitMatch[3], 10);
    const parts = val.split(delim);
    return idx < 0 ? parts[parts.length + idx] : parts[idx];
  }

  // coalesce(a, b, c)
  if (s.startsWith('coalesce(') && s.endsWith(')')) {
    const args = splitByTopLevelCommas(s.slice(9, -1));
    for (const arg of args) {
      const v = evaluateScalarExpression(arg, row, ctx);
      if (v !== undefined && v !== null && v !== '') return v;
    }
    return null;
  }

  // strcat(...)
  if (s.startsWith('strcat(') && s.endsWith(')')) {
    const args = splitByTopLevelCommas(s.slice(7, -1));
    return args.map(arg => String(evaluateScalarExpression(arg, row, ctx) || '')).join('');
  }

  // iff(cond, trueVal, falseVal)
  if (s.startsWith('iff(') && s.endsWith(')')) {
    const args = splitByTopLevelCommas(s.slice(4, -1));
    if (args.length >= 3) {
      const condResult = evaluateCondition(args[0], row, ctx);
      return condResult
        ? evaluateScalarExpression(args[1], row, ctx)
        : evaluateScalarExpression(args[2], row, ctx);
    }
  }

  // datetime_diff('unit', t1, t2)
  const diffMatch = s.match(/^datetime_diff\((['"].*?['"]),\s*(.+?),\s*(.+?)\)$/);
  if (diffMatch) {
    const unit = unquote(diffMatch[1]).toLowerCase();
    const t1 = new Date(evaluateScalarExpression(diffMatch[2], row, ctx)).getTime();
    const t2 = new Date(evaluateScalarExpression(diffMatch[3], row, ctx)).getTime();
    const diffMs = t1 - t2;

    if (unit === 'second') return Math.round(diffMs / 1000);
    if (unit === 'minute') return Math.round(diffMs / (60 * 1000));
    if (unit === 'hour') return diffMs / (3600 * 1000);
    return diffMs;
  }

  // geo_distance_2points(lat1, lon1, lat2, lon2)
  const geoMatch = s.match(/^geo_distance_2points\((.+?),\s*(.+?),\s*(.+?),\s*(.+?)\)$/);
  if (geoMatch) {
    const lat1 = Number(evaluateScalarExpression(geoMatch[1], row, ctx));
    const lon1 = Number(evaluateScalarExpression(geoMatch[2], row, ctx));
    const lat2 = Number(evaluateScalarExpression(geoMatch[3], row, ctx));
    const lon2 = Number(evaluateScalarExpression(geoMatch[4], row, ctx));

    if (isNaN(lat1) || isNaN(lon1) || isNaN(lat2) || isNaN(lon2)) return null;

    // Haversine formula (returns distance in meters)
    const R = 6371000;
    const dLat = ((lat2 - lat1) * Math.PI) / 180;
    const dLon = ((lon2 - lon1) * Math.PI) / 180;
    const a =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos((lat1 * Math.PI) / 180) * Math.cos((lat2 * Math.PI) / 180) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c;
  }

  // ago(duration) -> ISO timestamp relative to ctx.referenceNowMs
  if (s.startsWith('ago(') && s.endsWith(')')) {
    const inner = s.slice(4, -1).trim();
    const resolved = ctx.params.has(inner) ? ctx.params.get(inner) : parseScalarLiteral(inner, ctx);
    const durationMs = Number(resolved);
    if (isNaN(durationMs)) {
      throw new Error(`Invalid duration argument in ago(${inner})`);
    }
    return new Date(ctx.referenceNowMs - durationMs).toISOString();
  }

  // now() -> ISO timestamp for ctx.referenceNowMs
  if (s === 'now()') {
    return new Date(ctx.referenceNowMs).toISOString();
  }

  // Reject unknown scalar function calls explicitly
  const fnMatch = s.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
  if (fnMatch) {
    throw new Error(`Unsupported KQL scalar function: '${fnMatch[1]}'`);
  }

  // Direct column or literal
  return getFieldValue(row, s) ?? resolveScalar(s, ctx);
}

function evaluateSummarize(
  rows: Record<string, any>[],
  clause: string,
  ctx: KqlExecutionContext
): Record<string, any>[] {
  const byIdx = clause.indexOf(' by ');
  let aggClause = clause;
  let byClause = '';

  if (byIdx >= 0) {
    aggClause = clause.slice(0, byIdx).trim();
    byClause = clause.slice(byIdx + 4).trim();
  }

  const groupCols = byClause ? splitByTopLevelCommas(byClause).map(c => c.trim()) : [];
  const aggs = splitByTopLevelCommas(aggClause).map(a => a.trim());

  // Group rows
  const groups = new Map<string, Record<string, any>[]>();

  for (const row of rows) {
    const key = groupCols.map(col => {
      let targetCol = col;
      if (col.includes('=')) {
        targetCol = col.split('=')[1].trim();
      }
      const binMatch = targetCol.match(/^bin\((.+?),\s*(.+?)\)$/);
      if (binMatch) {
        const innerCol = binMatch[1].trim();
        const win = binMatch[2].trim();
        const timeVal = getFieldValue(row, innerCol);
        const winMs = resolveScalar(win, ctx) || 1800000;
        const timeMs = new Date(timeVal).getTime();
        if (!isNaN(timeMs) && typeof winMs === 'number') {
          return new Date(Math.floor(timeMs / winMs) * winMs).toISOString();
        }
        return 'bin';
      }
      return String(getFieldValue(row, targetCol) ?? '');
    }).join('|||');

    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key)!.push(row);
  }

  const output: Record<string, any>[] = [];

  for (const [, groupRows] of groups.entries()) {
    const sampleRow = groupRows[0];
    const newRecord: Record<string, any> = {};

    // Grouping keys
    for (const col of groupCols) {
      if (col.includes('=')) {
        const [alias, realCol] = col.split('=').map(x => x.trim());
        const binMatch = realCol.match(/^bin\((.+?),\s*(.+?)\)$/);
        if (binMatch) {
          const innerCol = binMatch[1].trim();
          const win = binMatch[2].trim();
          const timeVal = getFieldValue(sampleRow, innerCol);
          const winMs = resolveScalar(win, ctx) || 1800000;
          const timeMs = new Date(timeVal).getTime();
          newRecord[alias] = (!isNaN(timeMs) && typeof winMs === 'number')
            ? new Date(Math.floor(timeMs / winMs) * winMs).toISOString()
            : timeVal;
        } else {
          newRecord[alias] = getFieldValue(sampleRow, realCol);
        }
      } else if (col.startsWith('bin(')) {
        const innerCol = col.match(/^bin\((.+?),\s*(.+?)\)$/)?.[1]?.trim() || 'Timestamp';
        newRecord[innerCol] = getFieldValue(sampleRow, innerCol);
      } else {
        newRecord[col] = getFieldValue(sampleRow, col);
      }
    }

    // Aggregations
    for (const agg of aggs) {
      const eqIdx = agg.indexOf('=');
      const targetName = eqIdx >= 0 ? agg.slice(0, eqIdx).trim() : agg;
      const rawFunc = eqIdx >= 0 ? agg.slice(eqIdx + 1).trim() : agg;

      if (rawFunc === 'count()') {
        newRecord[targetName] = groupRows.length;
      } else if (rawFunc.startsWith('countif(')) {
        const cond = rawFunc.slice(8, -1).trim();
        newRecord[targetName] = groupRows.filter(r => evaluateCondition(cond, r, ctx)).length;
      } else if (rawFunc.startsWith('dcount(')) {
        const col = rawFunc.slice(7, -1).trim();
        const set = new Set(groupRows.map(r => getFieldValue(r, col)));
        newRecord[targetName] = set.size;
      } else if (rawFunc.startsWith('dcountif(')) {
        const [col, cond] = splitByTopLevelCommas(rawFunc.slice(9, -1));
        const matching = groupRows.filter(r => evaluateCondition(cond.trim(), r, ctx));
        newRecord[targetName] = new Set(matching.map(r => getFieldValue(r, col.trim())).filter(x => x !== undefined && x !== null && x !== '')).size;
      } else if (rawFunc.startsWith('make_set(')) {
        const [col, limit] = splitByTopLevelCommas(rawFunc.slice(9, -1));
        const maxLimit = limit ? parseInt(limit.trim(), 10) : 50;
        newRecord[targetName] = Array.from(new Set(groupRows.map(r => getFieldValue(r, col.trim())).filter(Boolean))).slice(0, maxLimit);
      } else if (rawFunc.startsWith('make_set_if(')) {
        const [col, cond, limit] = splitByTopLevelCommas(rawFunc.slice(12, -1));
        const matching = groupRows.filter(r => evaluateCondition(cond.trim(), r, ctx));
        const maxLimit = limit ? parseInt(limit.trim(), 10) : 50;
        newRecord[targetName] = Array.from(new Set(matching.map(r => getFieldValue(r, col.trim())).filter(Boolean))).slice(0, maxLimit);
      } else if (rawFunc.startsWith('min(')) {
        const col = rawFunc.slice(4, -1).trim();
        newRecord[targetName] = groupRows.map(r => getFieldValue(r, col)).sort()[0];
      } else if (rawFunc.startsWith('max(')) {
        const col = rawFunc.slice(4, -1).trim();
        newRecord[targetName] = groupRows.map(r => getFieldValue(r, col)).sort().reverse()[0];
      } else if (rawFunc.startsWith('take_any(')) {
        const col = rawFunc.slice(9, -1).trim();
        newRecord[targetName] = getFieldValue(sampleRow, col);
      } else if (rawFunc.startsWith('avg(')) {
        const col = rawFunc.slice(4, -1).trim();
        const nums = groupRows.map(r => Number(getFieldValue(r, col))).filter(n => !isNaN(n));
        newRecord[targetName] = nums.length > 0 ? nums.reduce((a, b) => a + b, 0) / nums.length : 0;
      } else if (rawFunc.startsWith('stdev(')) {
        const col = rawFunc.slice(6, -1).trim();
        const nums = groupRows.map(r => Number(getFieldValue(r, col))).filter(n => !isNaN(n));
        if (nums.length <= 1) {
          newRecord[targetName] = 0;
        } else {
          const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
          const variance = nums.reduce((a, b) => a + Math.pow(b - mean, 2), 0) / (nums.length - 1);
          newRecord[targetName] = Math.sqrt(variance);
        }
      } else {
        throw new Error(`Unsupported KQL aggregation function: '${rawFunc}'`);
      }
    }

    output.push(newRecord);
  }

  return output;
}

function evaluateProject(rows: Record<string, any>[], clause: string, ctx: KqlExecutionContext): Record<string, any>[] {
  const cols = splitByTopLevelCommas(clause).map(c => c.trim());
  return rows.map(row => {
    const projected: Record<string, any> = {};
    for (const c of cols) {
      if (c.includes('=')) {
        const [target, src] = c.split('=').map(x => x.trim());
        projected[target] = getFieldValue(row, src) ?? evaluateScalarExpression(src, row, ctx);
      } else {
        projected[c] = getFieldValue(row, c);
      }
    }
    return projected;
  });
}

function evaluateSort(rows: Record<string, any>[], clause: string): Record<string, any>[] {
  const parts = splitByTopLevelCommas(clause.replace(/^by\s+/, '')).map(p => p.trim());
  const copy = [...rows];

  copy.sort((a, b) => {
    for (const part of parts) {
      const [col, dir] = part.split(/\s+/);
      const isDesc = dir && dir.toLowerCase() === 'desc';
      const valA = getFieldValue(a, col);
      const valB = getFieldValue(b, col);

      if (valA === valB) continue;
      if (valA === undefined || valA === null) return isDesc ? 1 : -1;
      if (valB === undefined || valB === null) return isDesc ? -1 : 1;

      if (valA < valB) return isDesc ? 1 : -1;
      if (valA > valB) return isDesc ? -1 : 1;
    }
    return 0;
  });

  return copy;
}

function evaluatePartition(
  rows: Record<string, any>[],
  clause: string,
  ctx: KqlExecutionContext
): Record<string, any>[] {
  const match = clause.match(/^by\s+([A-Za-z0-9_]+)\s*\(([\s\S]+)\)$/);
  if (!match) return rows;

  const keyCol = match[1].trim();
  const subPipe = match[2].trim();

  // Group by key
  const groups = new Map<any, Record<string, any>[]>();
  for (const row of rows) {
    const key = getFieldValue(row, keyCol);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(row);
  }

  const allResults: Record<string, any>[] = [];

  for (const [, partitionRows] of groups.entries()) {
    const subCtx: KqlExecutionContext = {
      datasets: new Map([['__partition__', partitionRows]]),
      params: ctx.params,
      subqueries: ctx.subqueries,
      referenceNowMs: ctx.referenceNowMs
    };
    const executed = executePipeline(`__partition__ | ${subPipe}`, subCtx);
    allResults.push(...executed);
  }

  return allResults;
}

function evaluateJoin(
  rows: Record<string, any>[],
  clause: string,
  ctx: KqlExecutionContext
): Record<string, any>[] {
  const onIdx = clause.lastIndexOf(' on ');
  if (onIdx < 0) return rows;

  const leftPart = clause.slice(0, onIdx).trim();
  const onCondition = clause.slice(onIdx + 4).trim();

  // Parse target table/subquery
  const subMatch = leftPart.match(/kind\s*=\s*([a-zA-Z]+)\s*\(([\s\S]+)\)/) ||
                   leftPart.match(/\(([\s\S]+)\)/) ||
                   leftPart.match(/kind\s*=\s*([a-zA-Z]+)\s+([A-Za-z0-9_]+)/);

  let rightRows: Record<string, any>[] = [];
  if (subMatch) {
    const inner = subMatch[2] || subMatch[1];
    if (ctx.subqueries.has(inner.trim())) {
      rightRows = ctx.subqueries.get(inner.trim())!;
    } else {
      rightRows = executePipeline(inner.trim(), ctx);
    }
  }

  let leftKey = '';
  let rightKey = '';

  const eqIdx = onCondition.indexOf('==');
  if (eqIdx >= 0) {
    leftKey = onCondition.slice(0, eqIdx).trim().replace(/^\$left\./, '').trim();
    rightKey = onCondition.slice(eqIdx + 2).trim().replace(/^\$right\./, '').trim();
  } else {
    leftKey = onCondition.trim().replace(/^\$left\./, '').trim();
    rightKey = leftKey;
  }

  const joined: Record<string, any>[] = [];
  for (const left of rows) {
    const lVal = getFieldValue(left, leftKey);
    const matches =
      lVal !== undefined && lVal !== null
        ? rightRows.filter(right => getFieldValue(right, rightKey) === lVal)
        : [];

    if (matches.length > 0) {
      for (const m of matches) {
        joined.push({ ...left, ...m });
      }
    } else if (leftPart.includes('leftouter')) {
      joined.push({ ...left });
    }
  }

  return joined;
}

function evaluateMvExpand(rows: Record<string, any>[], clause: string): Record<string, any>[] {
  let targetCol = '';
  let srcCol = '';

  const eqMatch = clause.match(/^([A-Za-z0-9_]+)\s*=\s*([A-Za-z0-9_]+)/);
  if (eqMatch) {
    targetCol = eqMatch[1].trim();
    srcCol = eqMatch[2].trim();
  } else {
    const colMatch = clause.match(/^([A-Za-z0-9_]+)/);
    if (!colMatch) return rows;
    targetCol = colMatch[1];
    srcCol = colMatch[1];
  }

  const expanded: Record<string, any>[] = [];
  for (const row of rows) {
    const val = getFieldValue(row, srcCol);
    if (Array.isArray(val)) {
      for (const item of val) {
        expanded.push({ ...row, [targetCol]: item });
      }
    } else {
      expanded.push(row);
    }
  }

  return expanded;
}

function getFieldValue(obj: Record<string, any>, pathStr: string): any {
  if (!obj || !pathStr) return undefined;
  if (pathStr in obj) return obj[pathStr];

  const parts = pathStr.split('.');
  let curr: any = obj;
  for (const part of parts) {
    if (curr === undefined || curr === null) return undefined;
    const arrMatch = part.match(/^([A-Za-z0-9_]+)\[(\d+)\]$/);
    if (arrMatch) {
      curr = curr[arrMatch[1]];
      if (Array.isArray(curr)) {
        curr = curr[parseInt(arrMatch[2], 10)];
      } else {
        return undefined;
      }
    } else {
      curr = curr[part];
    }
  }
  return curr;
}

function resolveScalar(expr: string, ctx: KqlExecutionContext): any {
  const s = expr.trim();
  if (!s) return undefined;
  if (ctx.params.has(s)) return ctx.params.get(s);
  if (
    (s.startsWith('"') && s.endsWith('"')) ||
    (s.startsWith("'") && s.endsWith("'")) ||
    (s.startsWith('@"') && s.endsWith('"')) ||
    (s.startsWith("@'") && s.endsWith("'"))
  ) {
    return unquote(s);
  }
  if (!isNaN(Number(s))) return Number(s);
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === 'real(null)') return null;
  // Unquoted identifier not found in row or params -> missing column value
  return undefined;
}

function resolveList(expr: string, ctx: KqlExecutionContext): any[] {
  const trimmed = expr.trim();
  if (ctx.params.has(trimmed)) {
    const val = ctx.params.get(trimmed);
    return Array.isArray(val) ? val : [val];
  }
  if (trimmed.startsWith('(') && trimmed.endsWith(')')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    if (ctx.params.has(inner)) {
      const val = ctx.params.get(inner);
      return Array.isArray(val) ? val : [val];
    }
    return splitByTopLevelCommas(inner).map(item => unquote(item));
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      const inner = trimmed.slice(1, -1).trim();
      return splitByTopLevelCommas(inner).map(item => unquote(item));
    }
  }
  const parsed = parseScalarLiteral(trimmed, ctx);
  return Array.isArray(parsed) ? parsed : [parsed];
}

function unquote(s: string): string {
  if (!s) return '';
  let trimmed = s.trim();
  if (trimmed.startsWith('@')) {
    trimmed = trimmed.slice(1).trim();
  }
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function splitByTopLevelCommas(input: string): string[] {
  const parts: string[] = [];
  let current = '';
  let parenDepth = 0;
  let inQuote = false;
  let isVerbatim = false;
  let quoteChar = '';

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (!inQuote) {
      if (char === '@' && (input[i + 1] === '"' || input[i + 1] === "'")) {
        inQuote = true;
        isVerbatim = true;
        quoteChar = input[i + 1];
        current += char + quoteChar;
        i++;
        continue;
      } else if (char === '"' || char === "'") {
        inQuote = true;
        isVerbatim = false;
        quoteChar = char;
      }
    } else {
      if (char === quoteChar) {
        if (isVerbatim) {
          inQuote = false;
          isVerbatim = false;
        } else if (input[i - 1] !== '\\') {
          inQuote = false;
        }
      }
    }

    if (!inQuote) {
      if (char === '(' || char === '[' || char === '{') {
        parenDepth++;
      } else if (char === ')' || char === ']' || char === '}') {
        parenDepth--;
      } else if (char === ',' && parenDepth === 0) {
        parts.push(current.trim());
        current = '';
        continue;
      }
    }

    current += char;
  }

  if (current.trim()) {
    parts.push(current.trim());
  }

  return parts;
}

function stripKqlComments(queryText: string): string {
  const cleanedLines: string[] = [];
  for (const rawLine of queryText.split('\n')) {
    let inQuote = false;
    let isVerbatim = false;
    let quoteChar = '';
    let cutIdx = -1;

    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if (!inQuote) {
        if (ch === '/' && rawLine[i + 1] === '/') {
          cutIdx = i;
          break;
        }
        if (ch === '@' && (rawLine[i + 1] === '"' || rawLine[i + 1] === "'")) {
          inQuote = true;
          isVerbatim = true;
          quoteChar = rawLine[i + 1];
          i++;
          continue;
        }
        if (ch === '"' || ch === "'") {
          inQuote = true;
          isVerbatim = false;
          quoteChar = ch;
        }
      } else if (ch === quoteChar) {
        if (isVerbatim) {
          if (rawLine[i + 1] === quoteChar) {
            i++; // escaped "" inside verbatim string
          } else {
            inQuote = false;
            isVerbatim = false;
          }
        } else if (rawLine[i - 1] !== '\\') {
          inQuote = false;
        }
      }
    }

    const trimmed = (cutIdx >= 0 ? rawLine.slice(0, cutIdx) : rawLine).trim();
    if (trimmed.length > 0) {
      cleanedLines.push(trimmed);
    }
  }
  return cleanedLines.join(' ');
}

function kustoHasTerm(haystack: string, needle: string): boolean {
  if (!needle) return false;
  const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startsAlnum = /^[A-Za-z0-9]/.test(needle);
  const endsAlnum = /[A-Za-z0-9]$/.test(needle);
  const prefix = startsAlnum ? '(?:^|[^A-Za-z0-9])' : '';
  const suffix = endsAlnum ? '(?:$|[^A-Za-z0-9])' : '';
  const re = new RegExp(`${prefix}${escaped}${suffix}`, 'i');
  return re.test(haystack);
}

function isPrivateIp(ip: string): boolean {
  if (!ip) return false;
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('127.')) return true;
  if (ip.startsWith('172.')) {
    const secondOctet = parseInt(ip.split('.')[1], 10);
    if (secondOctet >= 16 && secondOctet <= 31) return true;
  }
  return false;
}
