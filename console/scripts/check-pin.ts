import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, REPO_ROOT, readPinConfig, resolveStx } from './resolve-stx.ts'

export function verifyStxPin(): {
  pantryVersion: string
  ciCommit: string
  resolvedSource: string
} {
  const pin = readPinConfig()
  const pkg = JSON.parse(readFileSync(join(CONSOLE_DIR, 'package.json'), 'utf8')) as {
    dependencies?: Record<string, string>
  }

  const declared = pkg.dependencies?.[pin.stx.package]
  if (declared !== pin.stx.pantry_version) {
    throw new Error(
      `STX pin mismatch: console/package.json declares ${pin.stx.package}@${declared ?? 'missing'}, expected ${pin.stx.pantry_version} from console/stx.pin.json`,
    )
  }

  const ciWorkflow = readFileSync(join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8')
  if (!ciWorkflow.includes(pin.stx.ci_commit)) {
    throw new Error(
      `STX CI commit mismatch: .github/workflows/ci.yml does not pin ${pin.stx.ci_commit} from console/stx.pin.json`,
    )
  }

  const resolved = resolveStx()
  if (resolved.source === 'pantry' && resolved.version !== pin.stx.pantry_version) {
    throw new Error(
      `Installed Pantry @stacksjs/stx version (${resolved.version}) does not match pinned version (${pin.stx.pantry_version})`,
    )
  }

  return {
    pantryVersion: pin.stx.pantry_version,
    ciCommit: pin.stx.ci_commit,
    resolvedSource: resolved.source,
  }
}

if (import.meta.main) {
  const result = verifyStxPin()
  console.log(
    `STX pin verified: @stacksjs/stx@${result.pantryVersion} (source=${result.resolvedSource}, ci_commit=${result.ciCommit.slice(0, 12)})`,
  )
}
