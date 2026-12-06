import { build } from 'esbuild'
import { chmodSync } from 'node:fs'

const shared = {
  bundle: true,
  platform: 'node',
  target: 'node18',
  format: 'esm',
  external: ['@ast-grep/cli'],
  logLevel: 'info',
}

await build({
  ...shared,
  entryPoints: ['src/cli.ts'],
  outfile: 'dist/cli.js',
  banner: {
    js: "#!/usr/bin/env node\nimport{createRequire as __cr}from'node:module';const require=__cr(import.meta.url);",
  },
})
chmodSync('dist/cli.js', 0o755)

await build({
  ...shared,
  entryPoints: ['src/index.ts'],
  outfile: 'dist/index.js',
  banner: { js: "import{createRequire as __cr}from'node:module';const require=__cr(import.meta.url);" },
})
