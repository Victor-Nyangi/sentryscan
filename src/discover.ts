import { readdirSync, statSync, existsSync, readFileSync } from 'node:fs'
import { join, extname, basename } from 'node:path'
import { spawnSync } from 'node:child_process'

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

/**
 * Files git would consider part of the project under `dir`: tracked files
 * plus untracked files that are not ignored, relative to `dir`. Returns
 * undefined when git is unavailable or `dir` is not inside a work tree, so
 * the caller falls back to walking the filesystem (an unpacked tarball has
 * no .git and must still be scanned).
 *
 * Without this, a git-ignored `.env.local` was reported as a credential
 * "committed to the repository", and every local scan read it.
 */
function gitListFiles(dir: string): string[] | undefined {
  const git = (args: string[]) => spawnSync('git', ['-c', 'core.fsmonitor=false', ...args], {
    cwd: dir, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024,
  })
  const inside = git(['rev-parse', '--is-inside-work-tree'])
  if (inside.error || inside.status !== 0 || inside.stdout.trim() !== 'true') return undefined
  const ls = git(['ls-files', '--cached', '--others', '--exclude-standard', '-z'])
  if (ls.error || ls.status !== 0) return undefined
  return [...new Set(ls.stdout.split('\0').filter(Boolean))]
}

export function discover(roots: string[]): Discovered {
  const sqlFiles: string[] = []
  const textFiles: string[] = []

  const classify = (p: string): void => {
    const name = basename(p)
    const ext = extname(name)
    if (ext === '.sql') sqlFiles.push(p)
    // .env has no extension-dot form, so match the name too.
    if (SECRET_SCAN_EXT.has(ext) || name.startsWith('.env')) textFiles.push(p)
  }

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
      classify(p)
    }
  }

  const fromGit = (dir: string, listed: string[]): void => {
    for (const rel of listed) {
      // Same exclusions as the walk, in case dependency or build output was
      // committed.
      if (rel.split('/').some((seg) => SKIP_DIRS.has(seg))) continue
      const p = join(dir, rel)
      // --cached also lists files deleted from the work tree, and gitlinks
      // (submodules) appear as directories.
      try { if (!statSync(p).isFile()) continue } catch { continue }
      classify(p)
    }
  }

  for (const r of roots) {
    try {
      if (statSync(r).isDirectory()) {
        const listed = gitListFiles(r)
        if (listed) fromGit(r, listed)
        else walk(r)
      } else {
        // A file named explicitly on the command line is scanned as given.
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
