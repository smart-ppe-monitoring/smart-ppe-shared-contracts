import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const sharedRoot = path.resolve(__dirname, "..");
const workspaceRoot = path.resolve(sharedRoot, "..");

const IDENTITY_SERVICE = "smart-ppe-identity-service";

const SATELLITE_SERVICES = [
  "smart-ppe-camera-service",
  "smart-ppe-incident-service",
  "smart-ppe-notification-service",
  "smart-ppe-reporting-service",
  "smart-ppe-site-service",
  "smart-ppe-media-service",
];

const ALL_SERVICES = [IDENTITY_SERVICE, ...SATELLITE_SERVICES];

const SYNC_FILES = [
  // Satellite auth & maintenance guards
  {
    source: "src/helpers/jwks.helper.ts",
    target: "src/common/helpers/jwks.helper.ts",
    services: SATELLITE_SERVICES,
  },
  {
    source: "src/helpers/maintenance-guard.helper.ts",
    target: "src/common/helpers/maintenance-guard.helper.ts",
    services: SATELLITE_SERVICES,
  },
  {
    source: "src/helpers/token-revocation.helper.ts",
    target: "src/common/helpers/token-revocation.helper.ts",
    services: SATELLITE_SERVICES,
  },
  // Core security helpers & constants synced across Identity + all 6 satellites
  {
    source: "src/constants/date.constant.ts",
    target: "src/common/constants/date.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/jwt.constant.ts",
    target: "src/common/constants/jwt.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/maintenance.constant.ts",
    target: "src/common/constants/maintenance.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/permission.constant.ts",
    target: "src/common/constants/permission.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/gateway.constant.ts",
    target: "src/common/constants/gateway.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/incident.constant.ts",
    target: "src/common/constants/incident.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/site.constant.ts",
    target: "src/common/constants/site.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/role.constant.ts",
    target: "src/common/constants/role.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/rule-catalog.constant.ts",
    target: "src/common/constants/rule-catalog.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/kafka.constant.ts",
    target: "src/common/constants/kafka.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/constants/system-config.constant.ts",
    target: "src/common/constants/system-config.constant.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/errors/error-code.ts",
    target: "src/common/errors/error-code.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/types/express.ts",
    target: "src/common/types/express.d.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/pagination.helper.ts",
    target: "src/common/helpers/pagination.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/uuid.helper.ts",
    target: "src/common/helpers/uuid.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/ip.helper.ts",
    target: "src/common/helpers/ip.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/date.helper.ts",
    target: "src/common/helpers/date.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/trace-context.helper.ts",
    target: "src/common/helpers/trace-context.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/structured-logger.helper.ts",
    target: "src/common/helpers/structured-logger.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/helpers/metrics.helper.ts",
    target: "src/common/helpers/metrics.helper.ts",
    services: ALL_SERVICES,
  },
  {
    source: "src/validations/common.validation.ts",
    target: "src/common/validations/common.validation.ts",
    services: ALL_SERVICES,
  },
  // Template helper for services rendering HTML/emails/notifications
  {
    source: "src/helpers/template.helper.ts",
    target: "src/common/helpers/template.helper.ts",
    services: [
      IDENTITY_SERVICE,
      "smart-ppe-notification-service",
      "smart-ppe-reporting-service",
    ],
  },
  // SSRF URL helper for services fetching external webhooks / notification media
  {
    source: "src/helpers/url.helper.ts",
    target: "src/common/helpers/url.helper.ts",
    services: [IDENTITY_SERVICE, "smart-ppe-notification-service"],
  },
  // Authenticated AES-256-GCM crypto helper for services encrypting secrets/payloads
  {
    source: "src/helpers/crypto.helper.ts",
    target: "src/common/helpers/crypto.helper.ts",
    services: [
      IDENTITY_SERVICE,
      "smart-ppe-notification-service",
      "smart-ppe-media-service",
      "smart-ppe-incident-service",
    ],
  },
];

const argv = process.argv.slice(2);
const args = new Set(argv);
const mode = args.has("--apply") ? "apply" : "check";
const serviceIdx = argv.indexOf("--service");
const onlyService = serviceIdx >= 0 ? argv[serviceIdx + 1] : undefined;
if (onlyService && !ALL_SERVICES.includes(onlyService)) {
  console.error(`[sync-common] Unknown service: ${onlyService}`);
  process.exit(1);
}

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

  const pairServices = filePair.services || SATELLITE_SERVICES;
  const targetServices = onlyService
    ? pairServices.filter((s) => s === onlyService)
    : pairServices;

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
