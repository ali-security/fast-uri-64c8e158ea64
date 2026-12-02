'use strict'

const test = require('tape')
const fastURI = require('..')

test('parse rejects a literal backslash in the authority as malformed (RFC 3986)', (t) => {
  // Regression for the host-confusion bypass: a literal "\" is invalid RFC 3986
  // syntax and must be flagged malformed, not silently rewritten. Otherwise "\"
  // acts as a host delimiter here while Node's native URL parses a different
  // host, defeating a host-based SSRF/redirect/origin allowlist.
  const cases = [
    'http://evil.com\\@allowed.com',
    'https://169.254.169.254\\@trusted.example.com',
    'http://127.0.0.1\\@public.example.com',
    'https://attacker.com\\@api.internal',
    'http://a\\@b',
    'ws://evil.com\\@allowed.com/chat',
    'wss://evil.com\\@allowed.com/chat',
    'http://evil.com\\%40allowed.com',
    '//evil.com\\@allowed.com'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(
      fastURI.parse(input).error,
      'URI authority must not contain a literal backslash.',
      input
    )
  })
})

test('normalize does not canonicalize a literal-backslash URI into a different valid URL', (t) => {
  const cases = [
    'http://evil.com\\@allowed.com',
    'https://attacker.com\\@api.internal'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(fastURI.normalize(input), input, input)
  })
})

test('parse leaves percent-encoded %5C untouched as encoded data (not rejected)', (t) => {
  // Only the literal "\" byte is rejected; %5C stays valid encoded data and
  // does not diverge from the native URL parser, so it must not be flagged.
  const input = 'http://evil.com%5C@allowed.com'
  const parsed = fastURI.parse(input)

  t.plan(2)
  t.notOk(parsed.error, '%5C is valid encoded data, not malformed')
  t.equal(parsed.host, new URL(input).hostname, '%5C host matches native URL (no divergence)')
})

test('parse does not reject a literal backslash in the query or fragment', (t) => {
  // The rejection is scoped to the authority/path (the host-confusion surface);
  // a backslash after "?"/"#" is normalized as encoded data as before.
  const parsed = fastURI.parse('http://host.example.com/?x=\\y#z\\w')

  t.plan(2)
  t.notOk(parsed.error, 'backslash in query/fragment does not mark the URI malformed')
  t.equal(parsed.host, 'host.example.com', 'host parsed normally')
})

test('equal rejects a URI whose authority contains a literal backslash', (t) => {
  // equal() must not re-serialize a URI parse() flags as malformed and compare
  // the result: the literal "\" form would otherwise equal its %5C-encoded
  // (valid, different-host) counterpart, defeating an origin allowlist.
  const pairs = [
    ['http://evil.com\\@allowed.com', 'http://evil.com%5C@allowed.com'],
    ['http://evil.com%5C@allowed.com', 'http://evil.com\\@allowed.com'],
    ['https://attacker.com\\@api.internal/x', 'https://attacker.com%5C@api.internal/x'],
    ['ws://evil.com\\@allowed.com/p', 'ws://evil.com%5C@allowed.com/p'],
    ['wss://evil.com\\@allowed.com/p', 'wss://evil.com%5c@allowed.com/p'],
    ['//evil.com\\@allowed.com/p', '//evil.com%5C@allowed.com/p'],
    ['http://evil.com\\@allowed.com', 'http://evil.com\\@allowed.com']
  ]

  t.plan(pairs.length)

  pairs.forEach(([a, b]) => {
    t.equal(fastURI.equal(a, b), false, `${a} vs ${b}`)
  })
})

test('parse rejects a malformed authority introducer (\\\\, /\\, \\/) in place of //', (t) => {
  // Regression: "\\", "/\\", "\\/" after the scheme colon are not valid authority
  // introducers. Node's URL treats "\\" as interchangeable with "/" on special
  // schemes, so "http:\\\\evil.com/path" would be parsed as host "evil.com" by
  // Node, but fast-uri must reject it as malformed to prevent SSRF/redirect bypass.
  const cases = [
    'http:\\\\evil.com/path',
    'http:/\\evil.com/path',
    'http:\\/evil.com/path',
    'ws:\\\\evil.com/chat',
    'wss:\\\\evil.com/chat',
    'ftp:\\\\evil.com/',
    '\\\\evil.com/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(
      fastURI.parse(input).error,
      'URI authority must not contain a literal backslash.',
      input
    )
  })
})

test('normalize does not canonicalize a malformed-authority-introducer URI', (t) => {
  const cases = [
    'http:\\\\evil.com/path',
    'http:/\\evil.com/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(fastURI.normalize(input), input, input)
  })
})

test('equal returns false for malformed-authority-introducer URIs', (t) => {
  const pairs = [
    ['http:\\\\evil.com/path', 'http://evil.com/path'],
    ['http:/\\evil.com/path', 'http://evil.com/path']
  ]

  t.plan(pairs.length)

  pairs.forEach(([left, right]) => {
    t.equal(fastURI.equal(left, right), false, `${left} != ${right}`)
  })
})

test('resolve throws on malformed authority introducer', (t) => {
  // resolve() returns a plain string with no error field, so the only safe
  // behavior is to throw when either component has a malformed authority.
  const pairs = [
    ['https://allowed.com/', '\\\\evil.com/path'],
    ['\\\\evil.com/path', 'https://allowed.com/'],
    ['https://allowed.com/', 'http:/\\evil.com/path'],
    ['https://allowed.com/', 'http:\\/evil.com/path']
  ]

  t.plan(pairs.length)

  pairs.forEach(([base, rel]) => {
    t.throws(
      () => fastURI.resolve(base, rel),
      /URI authority must not contain a literal backslash/,
      `${base} + ${rel}`
    )
  })
})

test('parse rejects a whitespace-split authority introducer (TAB, LF, CR)', (t) => {
  // The WHATWG URL parser removes TAB (U+0009), LF (U+000A) and CR (U+000D) from
  // the input before parsing, so a stripped character wedged into the introducer
  // ("/<TAB>\\", "/<TAB>/", or a leading "<TAB>//") reaches an authority in Node
  // while fast-uri would otherwise fold it into the path. These must be rejected
  // like the adjacent "\\", "/\\", "\\/" forms.
  const cases = [
    { input: '/\t\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '/\t/evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' },
    { input: '/\n\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '/\r\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '\t//evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' },
    { input: '\t/\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: 'https:/\t/evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' }
  ]

  t.plan(cases.length)

  cases.forEach(({ input, expectedError }) => {
    t.equal(fastURI.parse(input).error, expectedError, JSON.stringify(input))
  })
})

test('resolve throws on a whitespace-split authority introducer', (t) => {
  const pairs = [
    ['https://allowed.com/', '/\t\\evil.com/path'],
    ['https://allowed.com/', '/\t/evil.com/path'],
    ['https://allowed.com/', '/\n\\evil.com/path'],
    ['/\t/evil.com/path', 'https://allowed.com/']
  ]

  t.plan(pairs.length)

  pairs.forEach(([base, rel]) => {
    t.throws(
      () => fastURI.resolve(base, rel),
      /URI authority (must not contain a literal backslash|introducer must not contain whitespace)/,
      `${JSON.stringify(base)} + ${JSON.stringify(rel)}`
    )
  })
})

test('parse does not reject valid authority introducer patterns', (t) => {
  // No false positives: "//" introducer and scheme-less "//" must be valid.
  const cases = [
    'http://good.com/',
    'https://good.com/',
    'ws://good.com/chat',
    'wss://good.com/chat',
    'ftp://good.com/',
    '//good.com/path',
    '/absolute/path',
    'relative/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    const parsed = fastURI.parse(input)
    t.notOk(parsed.error, input)
  })
})

test('equal rejects a malformed authority introducer against its percent-encoded form', (t) => {
  // equal() must not re-serialize a URI parse() flags as malformed: the literal
  // "\" / TAB introducer form would otherwise be compared as a different, valid
  // URI. Encoded %5C / %09 are valid data and must not match the literal form.
  const pairs = [
    ['ws:/\\evil.com\\@allowed.com/p', 'ws:/%5Cevil.com%5C@allowed.com/p'],
    ['ws:/%5Cevil.com%5C@allowed.com/p', 'ws:/\\evil.com\\@allowed.com/p'],
    ['http:\\\\evil.com/', 'http:%5C%5Cevil.com/'],
    ['http:%5C%5Cevil.com/', 'http:\\\\evil.com/'],
    ['/\\evil.com/..', '/%5Cevil.com/..'],
    ['/%5Cevil.com/..', '/\\evil.com/..'],
    ['\t//evil.com/..', '%09//evil.com/..'],
    ['%09//evil.com/..', '\t//evil.com/..'],
    ['https:/\t/evil.com/path', 'https://evil.com/path'],
    ['https://evil.com/path', 'https:/\t/evil.com/path']
  ]

  t.plan(pairs.length)

  pairs.forEach(([left, right]) => {
    t.equal(fastURI.equal(left, right), false, `${JSON.stringify(left)} != ${JSON.stringify(right)}`)
  })
})

test('normalize does not canonicalize a whitespace-split authority introducer', (t) => {
  const cases = [
    '/\t/evil.com/path',
    '\t//evil.com/path',
    'https:/\t/evil.com/path',
    '/\t\\evil.com/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(fastURI.normalize(input), input, JSON.stringify(input))
  })
})

test('resolve throws on a whitespace-split authority introducer in either position', (t) => {
  const pairs = [
    ['https://allowed.com/', '\t//evil.com/path'],
    ['https://allowed.com/', 'https:/\t/evil.com/path'],
    ['\t//evil.com/path', 'https://allowed.com/'],
    ['https:/\t/evil.com/path', '/x']
  ]

  t.plan(pairs.length)

  pairs.forEach(([base, rel]) => {
    t.throws(
      () => fastURI.resolve(base, rel),
      /URI authority introducer must not contain whitespace/,
      `${JSON.stringify(base)} + ${JSON.stringify(rel)}`
    )
  })
})

test('parse does not reject percent-encoded or single-separator introducer lookalikes', (t) => {
  // Percent-encoded %5C / %09 are valid data, and a lone leading separator does
  // not introduce an authority, so none of these is flagged as malformed.
  const cases = [
    '%5C%5Cevil.com/path',
    '/%5Cevil.com/path',
    '%09//evil.com/path',
    '\\evil.com/path',
    '/\tpath',
    'file:///etc/hosts'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.notOk(fastURI.parse(input).error, JSON.stringify(input))
  })
})

test('equal does not decode a percent-encoded scheme into a different URI', (t) => {
  // equal() decodes a percent-encoded scheme before comparing, so the
  // scheme must not turn into an authority ("%2f%2f" -> "//") or a CRLF
  // header break ("%0d%0a") that then compares equal to a different URI.
  t.equal(
    fastURI.equal('%2f%2fevil.example:/pwn', '//evil.example:/pwn'),
    false,
    'encoded "//" scheme is not equal to an authority-bearing URI'
  )
  t.equal(
    fastURI.equal('//evil.example:/pwn', '%2f%2fevil.example:/pwn'),
    false,
    'encoded "//" scheme is not equal to an authority-bearing URI (reversed)'
  )
  t.equal(
    fastURI.equal('%0d%0aSet-Cookie:%20sid=attacker:/p', '\r\nSet-Cookie: sid=attacker:/p'),
    false,
    'encoded CRLF scheme is not equal to a raw CRLF scheme'
  )

  // "x%0d%0a%3Ay" has no scheme as written; equal() keeps its escapes as data
  // rather than decoding them into a CRLF scheme, so it never compares equal
  // to the raw CRLF-scheme form, and the comparison fails closed instead of
  // throwing or matching.
  const crlfAfterDecode = 'x%0d%0a%3Ay'
  const rawCrlfScheme = 'x\r\n:y'
  t.doesNotThrow(() => fastURI.equal(crlfAfterDecode, rawCrlfScheme), 'encoded CRLF does not throw')
  t.equal(fastURI.equal(crlfAfterDecode, rawCrlfScheme), false, 'encoded CRLF is not decoded into a CRLF scheme')
  t.equal(fastURI.equal(rawCrlfScheme, crlfAfterDecode), false, 'raw CRLF scheme is equal to nothing')

  // A valid percent-encoded scheme still compares by its decoded value.
  t.equal(fastURI.equal('ht%74ps://example.com:443/', 'https://example.com/'), true, 'valid encoded scheme')
  t.equal(fastURI.equal('w%73://example.com/chat', 'ws://example.com/chat'), true, 'valid encoded ws scheme')
  t.end()
})
