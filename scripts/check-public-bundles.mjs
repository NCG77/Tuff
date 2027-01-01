import fs from "node:fs";
import path from "node:path";

const NEXT_DIR = path.resolve(process.cwd(), ".next");
const SERVER_APP_DIR = path.join(NEXT_DIR, "server", "app");
const STATIC_CHUNKS_DIR = path.join(NEXT_DIR, "static", "chunks");

const FIREBASE_CHUNK_MARKER =
  /__FIREBASE_DEFAULTS__|FirebaseError|identitytoolkit\.googleapis\.com|@firebase\/auth|@firebase\/app|useAuth must be used within an AuthProvider|Missing Firebase config:/;

const PUBLIC_ROUTES = [
  { route: "/", htmlFile: "index.html" },
  { route: "/security", htmlFile: "security.html" },
  { route: "/src/landing_page", htmlFile: path.join("src", "landing_page.html") },
];

const AUTH_ROUTES = [
  { route: "/src/login_page", htmlFile: path.join("src", "login_page.html") },
  { route: "/src/signup_page", htmlFile: path.join("src", "signup_page.html") },
  { route: "/src/main_page", htmlFile: path.join("src", "main_page.html") },
];

function extractChunkNames(html) {
  const matches = html.matchAll(/\/_next\/static\/chunks\/([^"'\s<>]+\.js)/g);
  return [...new Set([...matches].map((match) => match[1]))];
}

function findFirebaseChunks(htmlRelativePath) {
  const htmlFullPath = path.join(SERVER_APP_DIR, htmlRelativePath);
  if (!fs.existsSync(htmlFullPath)) {
    throw new Error(
      `Missing built route HTML manifest: ${htmlFullPath}. Run "npm run build" first.`,
    );
  }

  const html = fs.readFileSync(htmlFullPath, "utf8");
  const chunkNames = extractChunkNames(html);
  const firebaseChunks = [];

  for (const chunkName of chunkNames) {
    const chunkPath = path.join(STATIC_CHUNKS_DIR, chunkName);
    if (!fs.existsSync(chunkPath)) continue;
    const contents = fs.readFileSync(chunkPath, "utf8");
    if (FIREBASE_CHUNK_MARKER.test(contents)) {
      firebaseChunks.push(chunkName);
    }
  }

  return { chunkCount: chunkNames.length, firebaseChunks };
}

let failed = false;

for (const { route, htmlFile } of PUBLIC_ROUTES) {
  const { chunkCount, firebaseChunks } = findFirebaseChunks(htmlFile);
  if (firebaseChunks.length > 0) {
    console.error(
      `FAIL: Public route ${route} (${htmlFile}) includes Firebase/Auth chunks: ${firebaseChunks.join(", ")}`,
    );
    failed = true;
  } else {
    console.log(
      `PASS: Public route ${route} (${chunkCount} chunks) excludes Firebase SDK and AuthProvider chunks.`,
    );
  }
}

for (const { route, htmlFile } of AUTH_ROUTES) {
  const { chunkCount, firebaseChunks } = findFirebaseChunks(htmlFile);
  if (firebaseChunks.length === 0) {
    console.error(
      `FAIL: Authenticated route ${route} (${htmlFile}) did not include any Firebase/Auth chunk.`,
    );
    failed = true;
  } else {
    console.log(
      `PASS: Authenticated route ${route} (${chunkCount} chunks) includes Firebase/Auth chunks: ${firebaseChunks.join(", ")}`,
    );
  }
}

if (failed) {
  process.exit(1);
}
