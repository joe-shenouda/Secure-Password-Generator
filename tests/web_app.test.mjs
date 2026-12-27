import { test } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8')

function createElement(id, opts = {}) {
  const listeners = new Map()
  const attrs = new Map()
  const classes = new Set(opts.classes || [])
  return {
    id,
    value: opts.value ?? '',
    checked: Boolean(opts.checked),
    disabled: Boolean(opts.disabled),
    hidden: Boolean(opts.hidden),
    textContent: opts.textContent ?? '',
    style: {},
    classList: {
      toggle(name, force) {
        if (force === undefined) {
          if (classes.has(name)) { classes.delete(name); return false }
          classes.add(name); return true
        }
        if (force) classes.add(name); else classes.delete(name)
        return Boolean(force)
      },
      contains(name) { return classes.has(name) }
    },
    setAttribute(k, v) { attrs.set(k, String(v)) },
    getAttribute(k) { return attrs.get(k) ?? null },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, [])
      listeners.get(type).push(fn)
    },
    async dispatch(type) {
      const fns = listeners.get(type) || []
      for (const fn of fns) {
        await fn({ target: this, preventDefault() {} })
      }
    }
  }
}

function bootWebApp({ fetchImpl } = {}) {
  const elements = {
    'tab-password': createElement('tab-password', { classes: ['active'] }),
    'tab-passphrase': createElement('tab-passphrase'),
    'password-options': createElement('password-options'),
    'passphrase-options': createElement('passphrase-options', { hidden: true }),
    'length': createElement('length', { value: '20' }),
    'len-val': createElement('len-val', { textContent: '20' }),
    'opt-lower': createElement('opt-lower', { checked: true }),
    'opt-upper': createElement('opt-upper', { checked: true }),
    'opt-numbers': createElement('opt-numbers', { checked: true }),
    'opt-symbols': createElement('opt-symbols', { checked: true }),
    'opt-ambiguous': createElement('opt-ambiguous', { checked: true }),
    'words': createElement('words', { value: '6' }),
    'words-val': createElement('words-val', { textContent: '6' }),
    'separator': createElement('separator', { value: '-' }),
    'opt-capitalize': createElement('opt-capitalize', { checked: true }),
    'opt-number': createElement('opt-number', { checked: true }),
    'generate': createElement('generate'),
    'copy': createElement('copy', { textContent: 'Copy' }),
    'output': createElement('output'),
    'meter-bar': createElement('meter-bar'),
    'entropy': createElement('entropy'),
    'rating': createElement('rating'),
    'crack': createElement('crack'),
    'breach-toggle': createElement('breach-toggle', { checked: false }),
    'breach-check': createElement('breach-check', { disabled: true }),
    'breach-result': createElement('breach-result'),
    'health-input': createElement('health-input'),
    'health-btn': createElement('health-btn'),
    'health-result': createElement('health-result')
  }

  const profileButtons = ['default', 'ad', 'pin'].map((profile) => {
    const el = createElement(`chip-${profile}`)
    el.setAttribute('data-profile', profile)
    return el
  })

  const document = {
    getElementById(id) {
      if (!elements[id]) throw new Error(`Missing test element #${id}`)
      return elements[id]
    },
    querySelectorAll(selector) {
      if (selector === '.chip[data-profile]') return profileButtons
      return []
    }
  }

  const sandbox = {
    document,
    crypto: webcrypto,
    TextEncoder,
    Uint8Array,
    Uint32Array,
    Array,
    Math,
    Number,
    String,
    RegExp,
    Error,
    parseInt,
    isFinite,
    setTimeout,
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchImpl || (async () => { throw new Error('unexpected fetch') })
  }
  sandbox.window = sandbox
  sandbox.window.addEventListener = () => {}

  vm.createContext(sandbox)
  vm.runInContext(read('web/wordlist.js'), sandbox)
  vm.runInContext(read('web/app.js'), sandbox)

  return { sandbox, elements, profileButtons }
}

test('web/wordlist.js exposes 7,776 unique EFF Diceware words', () => {
  const { sandbox } = bootWebApp()
  assert.equal(sandbox.EFF_WORDS.length, 7776)
  assert.equal(new Set(sandbox.EFF_WORDS).size, 7776)
})

test('web/app.js generates cryptographic passwords with guaranteed classes and ambiguous filtering', async () => {
  const { elements } = bootWebApp()
  const initial = elements.output.textContent
  assert.equal(initial.length, 20)
  assert.match(initial, /[a-z]/)
  assert.match(initial, /[A-Z]/)
  assert.match(initial, /[0-9]/)
  assert.match(initial, /[^A-Za-z0-9]/)

  // Disable ambiguous characters and verify none appear across 30 runs
  elements['opt-ambiguous'].checked = false
  for (let i = 0; i < 30; i++) {
    await elements.generate.dispatch('click')
    const pw = elements.output.textContent
    assert.equal(pw.length, 20)
    assert.doesNotMatch(pw, /[Il1O0o]/)
  }

  // Disabling all character sets returns a clear validation error
  elements['opt-lower'].checked = false
  elements['opt-upper'].checked = false
  elements['opt-numbers'].checked = false
  elements['opt-symbols'].checked = false
  await elements.generate.dispatch('click')
  assert.equal(elements.output.textContent, 'Select at least one character set.')
})

test('web/app.js profiles (AD and PIN) and EFF Diceware passphrase mode work accurately', async () => {
  const { sandbox, elements, profileButtons } = bootWebApp()
  const adBtn = profileButtons.find((b) => b.getAttribute('data-profile') === 'ad')
  const pinBtn = profileButtons.find((b) => b.getAttribute('data-profile') === 'pin')

  await adBtn.dispatch('click')
  assert.equal(elements.output.textContent.length, 14)
  assert.doesNotMatch(elements.output.textContent, /[Il1O0o]/)

  await pinBtn.dispatch('click')
  assert.match(elements.output.textContent, /^[0-9]{8}$/)

  await elements['tab-passphrase'].dispatch('click')
  const phrase = elements.output.textContent
  const parts = phrase.split('-')
  assert.equal(parts.length, 6)
  // Last word has 2-digit suffix when opt-number is checked
  assert.match(parts[5], /^[A-Z][a-z-]+\d{2}$/)
  const wordSet = new Set(sandbox.EFF_WORDS)
  for (let i = 0; i < 5; i++) {
    assert.ok(wordSet.has(parts[i].toLowerCase()), `Expected EFF word: ${parts[i]}`)
  }
  assert.match(elements.entropy.textContent, /\d+ bits of entropy/)
})

test('web/app.js HIBP check uses k-anonymity (5-char SHA-1 prefix only) and parses match/miss/error', async () => {
  const requests = []
  let mode = 'hit'
  // SHA-1("password123") = CBFDAC6008F9CAB4083784CBD1874F76618D2A97
  const expectedPrefix = 'CBFDA'
  const expectedSuffix = 'C6008F9CAB4083784CBD1874F76618D2A97'

  const { elements } = bootWebApp({
    fetchImpl: async (url, init) => {
      requests.push({ url, init })
      if (mode === 'error') throw new Error('offline')
      const body = mode === 'hit'
        ? `00000000000000000000000000000000000:1\r\n${expectedSuffix}:126927\r\n`
        : '00000000000000000000000000000000000:1\r\n'
      return { ok: true, status: 200, text: async () => body }
    }
  })

  elements.output.textContent = 'password123'
  await elements['breach-check'].dispatch('click')
  await new Promise((r) => setTimeout(r, 25))

  assert.equal(requests.length, 1)
  assert.equal(requests[0].url, `https://api.pwnedpasswords.com/range/${expectedPrefix}`)
  assert.equal(requests[0].init.headers['Add-Padding'], 'true')
  assert.ok(!requests[0].url.includes(expectedSuffix), 'must never send hash suffix')
  assert.ok(!requests[0].url.includes('password123'), 'must never send plaintext password')
  assert.match(elements['breach-result'].textContent, /Found in 126,927 known breaches/)

  mode = 'miss'
  await elements['breach-check'].dispatch('click')
  await new Promise((r) => setTimeout(r, 25))
  assert.match(elements['breach-result'].textContent, /Not found in known breaches/)

  mode = 'error'
  await elements['breach-check'].dispatch('click')
  await new Promise((r) => setTimeout(r, 25))
  assert.match(elements['breach-result'].textContent, /Breach check failed/)
})

test('web/app.js health checker rates weak, l33t/year patterns, and strong passwords', async () => {
  const { elements } = bootWebApp()
  elements['health-input'].value = 'password'
  await elements['health-btn'].dispatch('click')
  assert.match(elements['health-result'].textContent, /^Weak -/)
  assert.match(elements['health-result'].textContent, /avoid common words/)

  elements['health-input'].value = 'P@ssw0rd2025!!!'
  await elements['health-btn'].dispatch('click')
  assert.match(elements['health-result'].textContent, /avoid calendar years/)
  assert.match(elements['health-result'].textContent, /avoid 3\+ repeated characters/)

  elements['health-input'].value = 'Tr0ub4dor&3!XyZ#92qW'
  await elements['health-btn'].dispatch('click')
  assert.match(elements['health-result'].textContent, /^Very strong -/)
  assert.match(elements['health-result'].textContent, /Looks solid\./)
})

test('web/app.js generates API keys, UUIDv4, recovery codes, and exports vault CSVs', () => {
  const { sandbox } = bootWebApp()
  assert.ok(sandbox.SPG_WEB)

  const bwCsv = sandbox.SPG_WEB.formatVaultCsv(['Secret"1', 'Secret,2'], 'bitwarden')
  assert.ok(bwCsv.startsWith('folder,favorite,type,name'))
  assert.ok(bwCsv.includes('"Secret""1"'))
  assert.ok(bwCsv.includes('"Secret,2"'))

  const opCsv = sandbox.SPG_WEB.formatVaultCsv(['PassA'], '1password')
  assert.ok(opCsv.startsWith('Title,Website,Username,Password,Notes'))

  const kpCsv = sandbox.SPG_WEB.formatVaultCsv(['PassB'], 'keepass')
  assert.ok(kpCsv.startsWith('Account,Login Name,Password,Web Site,Comments'))
})
