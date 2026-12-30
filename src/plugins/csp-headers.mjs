import { createHash } from 'node:crypto'
import { glob, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parse } from 'node-html-parser'

/**
 * An integration that writes a Netlify `_headers` file with a Content-Security-Policy
 * that only allows the inline scripts and event handlers found in the built pages.
 */
export default function cspHeaders() {
  return {
    name: 'csp-headers',
    hooks: {
      'astro:build:done': async ({ dir }) => {
        const outDir = fileURLToPath(dir)
        const pages = []

        for await (const file of glob('**/*.html', { cwd: outDir })) {
          pages.push(await readFile(join(outDir, file), 'utf-8'))
        }

        const policy = getContentSecurityPolicy(pages)

        await writeFile(join(outDir, '_headers'), `/*\n  Content-Security-Policy: ${policy}\n`)
      }
    }
  }
}

export function getContentSecurityPolicy(pages) {
  const scripts = new Set()
  const handlers = new Set()

  for (const page of pages) {
    for (const element of parse(page).querySelectorAll('*')) {
      if (element.rawTagName === 'script' && !element.hasAttribute('src')) {
        scripts.add(getHash(element.innerHTML))
      }

      for (const [name, value] of Object.entries(element.attributes)) {
        if (name.startsWith('on')) handlers.add(getHash(value))
      }
    }
  }

  // Event handler attributes only match a hash together with 'unsafe-hashes'
  const handlerSources = handlers.size > 0 ? ["'unsafe-hashes'", ...[...handlers].sort()] : []

  const directives = {
    'default-src': ["'self'"],
    'script-src': [
      "'self'",
      'https://platform.twitter.com',
      ...[...scripts].sort(),
      ...handlerSources
    ],
    // Embeds, math and code blocks rely on style attributes
    'style-src': ["'self'", "'unsafe-inline'"],
    'img-src': ["'self'", 'data:', 'blob:', 'https:'],
    'font-src': ["'self'", 'data:'],
    'connect-src': ["'self'", 'https://api.github.com', 'https://neodb.social'],
    'frame-src': [
      'https://open.spotify.com',
      'https://platform.twitter.com',
      'https://player.bilibili.com',
      'https://www.youtube.com'
    ],
    'object-src': ["'none'"],
    'base-uri': ["'self'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'self'"]
  }

  return Object.entries(directives)
    .map(([directive, sources]) => `${directive} ${sources.join(' ')}`)
    .join('; ')
}

function getHash(content) {
  const normalized = content.replace(/\r\n?/g, '\n')

  return `'sha256-${createHash('sha256').update(normalized).digest('base64')}'`
}
