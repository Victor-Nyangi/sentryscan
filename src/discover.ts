import { readdirSync, statSync, existsSync, readFileSync } from 'node:fs'
import { join, extname } from 'node:path'

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'out', 'coverage',
  '.turbo', '.vercel', '.netlify', 'vendor', '__pycache__', '.venv',
])

export interface Discovered {
  sqlFiles: string[]
  textFiles: string[]
  framework: string[]
}

const SECRET_SCAN_EXT = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.yml', '.yaml',
  '.env', '.sh', '.toml', '.md', '.txt', '.pem',
])

export function discover(roots: string[]): Discovered {
  const sqlFiles: string[] = []
  const textFiles: string[] = []

  const walk = (dir: string): void => {
    let entries: string[]
    try { entries = readdirSync(dir) } catch { return }
    for (const name of entries) {
      if (SKIP_DIRS.has(name)) continue
      const p = join(dir, name)
      let st: ReturnType<typeof statSync>
      try { st = statSync(p) } catch { continue }
      if (st.isDirectory()) { walk(p); continue }
      if (!st.isFile()) continue
      const ext = extname(name)
      if (ext === '.sql') sqlFiles.push(p)
      // .env has no extension-dot form, so match the name too.
      if (SECRET_SCAN_EXT.has(ext) || name.startsWith('.env')) textFiles.push(p)
    }
  }

  for (const r of roots) {
    try {
      if (statSync(r).isDirectory()) walk(r)
      else {
        const ext = extname(r)
        if (ext === '.sql') sqlFiles.push(r)
        textFiles.push(r)
      }
    } catch { /* unreadable path */ }
  }

  return { sqlFiles, textFiles, framework: detectFramework(roots[0] ?? '.') }
}

/** Reported in the summary so a user can tell at a glance whether the
 *  framework-specific rules were even applicable to their project. */
export function detectFramework(root: string): string[] {
  const found: string[] = []
  const pkgPath = join(root, 'package.json')
  if (!existsSync(pkgPath)) return found
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, string>
      devDependencies?: Record<string, string>
    }
    const deps = { ...pkg.dependencies, ...pkg.devDependencies }
    const map: Record<string, string> = {
      next: 'Next.js',
      '@supabase/supabase-js': 'Supabase',
      '@prisma/client': 'Prisma',
      firebase: 'Firebase',
      react: 'React',
      express: 'Express',
      '@nestjs/core': 'NestJS',
    }
    for (const [dep, label] of Object.entries(map)) if (deps[dep]) found.push(label)
  } catch { /* unparseable package.json */ }
  return found
}
