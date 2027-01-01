import fs from "node:fs";
import path from "node:path";

const WORKFLOWS_DIR = path.resolve(
  process.cwd(),
  process.argv[2] ?? path.join(".github", "workflows"),
);

const USES_LINE_REGEX = /^(\s*)(?:-\s+)?uses:\s*(.+)$/;
const BLOCK_SCALAR_REGEX = /^(\s*)(?:-\s+)?[^#\s][^:]*:\s*[|>][+-]?\d*(?:\s+#.*)?$/;
const PINNED_SHA_REGEX = /^[^@\s]+@[0-9a-f]{40}$/;
const VERSION_COMMENT_REGEX = /^#\s*v\d+(?:\.\d+)*/;

function splitValueAndComment(rawValue) {
  let quote = null;
  for (let i = 0; i < rawValue.length; i += 1) {
    const ch = rawValue[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(rawValue[i - 1]))) {
      return {
        refPart: rawValue.slice(0, i).trim(),
        commentPart: rawValue.slice(i).trim(),
      };
    }
  }
  return { refPart: rawValue.trim(), commentPart: "" };
}

function stripQuotes(value) {
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    return value.slice(1, -1).trim();
  }
  return value;
}

function checkWorkflowFile(filePath, displayPath) {
  const contents = fs.readFileSync(filePath, "utf8");
  const lines = contents.split(/\r?\n/);
  const errors = [];
  let checkedCount = 0;
  let blockIndent = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const lineNumber = idx + 1;

    if (blockIndent !== null) {
      if (line.trim() === "") {
        continue;
      }
      const currentIndent = line.match(/^(\s*)/)[1].length;
      if (currentIndent > blockIndent) {
        continue;
      }
      blockIndent = null;
    }

    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }

    const blockMatch = line.match(BLOCK_SCALAR_REGEX);
    if (blockMatch) {
      blockIndent = blockMatch[1].length;
      continue;
    }

    const usesMatch = line.match(USES_LINE_REGEX);
    if (!usesMatch) {
      continue;
    }

    const { refPart, commentPart } = splitValueAndComment(usesMatch[2]);
    const actionRef = stripQuotes(refPart);

    if (actionRef.startsWith("./")) {
      continue;
    }

    checkedCount += 1;

    if (!PINNED_SHA_REGEX.test(actionRef)) {
      errors.push(
        `${displayPath}:${lineNumber}: "${actionRef}" must pin to a full 40-character hexadecimal commit SHA.`,
      );
      continue;
    }

    if (!VERSION_COMMENT_REGEX.test(commentPart)) {
      errors.push(
        `${displayPath}:${lineNumber}: "${actionRef}" must include a trailing version comment (e.g. "# v7.0.1").`,
      );
    }
  }

  return { checkedCount, errors };
}

if (!fs.existsSync(WORKFLOWS_DIR)) {
  console.error(`FAIL: Workflows directory not found: ${WORKFLOWS_DIR}`);
  process.exit(1);
}

const workflowFiles = fs
  .readdirSync(WORKFLOWS_DIR, { withFileTypes: true })
  .filter((entry) => entry.isFile() && /\.ya?ml$/i.test(entry.name))
  .map((entry) => entry.name)
  .sort();

if (workflowFiles.length === 0) {
  console.error(`FAIL: No workflow YAML files found in ${WORKFLOWS_DIR}`);
  process.exit(1);
}

let totalChecked = 0;
const allErrors = [];

for (const fileName of workflowFiles) {
  const fullPath = path.join(WORKFLOWS_DIR, fileName);
  const displayPath = path.relative(process.cwd(), fullPath) || fileName;
  const { checkedCount, errors } = checkWorkflowFile(fullPath, displayPath);
  totalChecked += checkedCount;
  if (errors.length > 0) {
    allErrors.push(...errors);
  } else {
    console.log(
      `PASS: ${displayPath} (${checkedCount} third-party action reference${checkedCount === 1 ? "" : "s"} verified).`,
    );
  }
}

if (allErrors.length > 0) {
  for (const err of allErrors) {
    console.error(`FAIL: ${err}`);
  }
  process.exit(1);
}

console.log(
  `PASS: All ${totalChecked} third-party action references across ${workflowFiles.length} workflow files are pinned to 40-char SHAs with version comments.`,
);
