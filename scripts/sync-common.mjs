import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const sharedRoot = path.resolve(__dirname, "..");
const workspaceRoot = path.resolve(sharedRoot, "..");

const SATELLITE_SERVICES = [
  "smart-ppe-camera-service",
  "smart-ppe-incident-service",
  "smart-ppe-notification-service",
  "smart-ppe-reporting-service",
  "smart-ppe-site-service",
  "smart-ppe-media-service",
];

const SYNC_FILES = [
  {
    source: "src/helpers/jwks.helper.ts",
    target: "src/common/helpers/jwks.helper.ts",
  },
  {
    source: "src/helpers/maintenance-guard.helper.ts",
    target: "src/common/helpers/maintenance-guard.helper.ts",
  },
];

const argv = process.argv.slice(2);
const args = new Set(argv);
const mode = args.has("--apply") ? "apply" : "check";
// --service <name>: chỉ kiểm tra/đồng bộ 1 repo (dùng từ script sync:check của satellite)
const serviceIdx = argv.indexOf("--service");
const onlyService = serviceIdx >= 0 ? argv[serviceIdx + 1] : undefined;
if (onlyService && !SATELLITE_SERVICES.includes(onlyService)) {
  console.error(`[sync-common] Unknown service: ${onlyService}`);
  process.exit(1);
}
const targetServices = onlyService ? [onlyService] : SATELLITE_SERVICES;

function normalizeEol(content) {
  return content.replace(/\r\n/g, "\n");
}

let drifted = 0;
let synced = 0;

for (const filePair of SYNC_FILES) {
  const sourcePath = path.join(sharedRoot, filePair.source);
  if (!fs.existsSync(sourcePath)) {
    console.error(`[sync-common] Missing canonical source: ${sourcePath}`);
    process.exit(1);
  }
  const canonicalRaw = fs.readFileSync(sourcePath, "utf8");
  const canonicalNorm = normalizeEol(canonicalRaw);

  for (const serviceName of targetServices) {
    const serviceDir = path.join(workspaceRoot, serviceName);
    if (!fs.existsSync(serviceDir)) {
      console.log(`[sync-common] Skip absent sibling repo: ${serviceName}`);
      continue;
    }

    const targetPath = path.join(serviceDir, filePair.target);
    const currentNorm = fs.existsSync(targetPath)
      ? normalizeEol(fs.readFileSync(targetPath, "utf8"))
      : null;

    if (currentNorm === canonicalNorm) {
      synced++;
      continue;
    }

    if (mode === "apply") {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, canonicalRaw, "utf8");
      synced++;
      console.log(`[sync-common] Updated ${serviceName}/${filePair.target}`);
    } else {
      drifted++;
      console.error(
        `[sync-common] DRIFT detected: ${serviceName}/${filePair.target} differs from @smart-ppe/common/${filePair.source}`,
      );
    }
  }
}

if (mode === "check" && drifted > 0) {
  console.error(
    `[sync-common] ${drifted} file(s) out of sync. Run 'pnpm run sync:common' from smart-ppe-shared-contracts.`,
  );
  process.exit(1);
}

console.log(`[sync-common] OK (${mode}): ${synced} synced file(s) verified.`);
