import { describe, expect, it } from 'vitest'

import { getContentSecurityPolicy } from '../../src/plugins/csp-headers.mjs'

const emptyHash = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWG3hSuFU='"
const abcHash = "'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='"

describe('getContentSecurityPolicy', () => {
  it('allows inline scripts by hash and ignores external ones', () => {
    const policy = getContentSecurityPolicy([
      '<script>abc</script><script src="/_astro/a.js"></script>',
      '<script type="module">abc</script>'
    ])

    expect(policy).toContain(`script-src 'self' https://platform.twitter.com ${abcHash};`)
    expect(policy).not.toContain(emptyHash)
  })

  it('allows inline event handlers by hash', () => {
    const policy = getContentSecurityPolicy(['<link rel="stylesheet" href="/a.css" onload="abc">'])

    expect(policy).toContain(`'unsafe-hashes' ${abcHash};`)
  })
})
