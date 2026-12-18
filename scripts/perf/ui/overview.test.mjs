import test from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { launchLocal } from './run.mjs'

const origin = 'http://127.0.0.1:38764'
const card = '#app .card[href="#/projects/demo"]'
const packages = state => '#app [data-overview-packages="' + state + '"]'

async function open(t, respond) {
  const browser = await launchLocal(origin)
  t.after(() => browser.close())
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  t.after(() => assert.deepEqual(errors, []))
  page.setDefaultTimeout(3000)
  await page.route('**/*', async route => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    const path = url.pathname
    if (path === '/' || /^\/ui\/static\/[\w.-]+$/.test(path)) {
      const file = path === '/' ? 'index.html' : path.split('/').pop()
      return route.fulfill({path: fileURLToPath(new URL('../../../internal/ui/static/' + file, import.meta.url))})
    }
    const result = await respond(path)
    const project = {name: 'demo', artifact_count: 1}
    const json = {'/api/v1/me': {name: 'tester', kind: 'user'}, '/api/v1/systeminfo': {},
      '/api/v1/projects': [project], '/api/v1/projects/demo': project}
    await route.fulfill(result ?? {json: json[path] ?? []})
  })
  await page.goto(origin + '/#/', {waitUntil: 'domcontentloaded'})
  return page
}

for (const path of ['/ui/docs', '/api/v1/ecosystems']) {
  test('project opens while waiting for ' + path, async t => {
    let release, started, requests = 0
    const gate = new Promise(resolve => { release = resolve })
    const pending = new Promise(resolve => { started = resolve })
    const page = await open(t, async p => {
      if (p === path) { requests++; started(); await gate }
      if (p === '/api/v1/ecosystems') return {json: [{id: 'go', packages: 73, versions: 100, vulnerable: 0}]}
    })
    try {
      await Promise.race([pending, delay(3000).then(() => { throw Error('missing ' + path) })])
      await delay(500)
      assert.ok(await page.locator(card).isVisible())
      if (path.endsWith('ecosystems')) assert.ok(await page.locator(packages('loading')).isVisible())
      await page.locator(card).click()
      await page.waitForURL('**/#/projects/demo**')
      await page.locator(card).waitFor({state: 'detached'})
      await page.locator('#app .tabs a[href="#/projects/demo/members"]').waitFor()
    } finally { release() }
    await page.waitForLoadState('networkidle')
    assert.equal(await page.locator('[data-overview-packages]').count(), 0)
    assert.match(page.url(), /#\/projects\/demo/)
    assert.equal(requests, 1)
    assert.equal(await page.locator('#sb-nav a[href="#/packages/go"] .count').textContent(), '73')
  })
}

test('failed summary can be retried without replacing the project', async t => {
  let calls = 0
  const page = await open(t, p => {
    if (p === '/ui/docs') return {status: 500, json: {}}
    if (p === '/api/v1/ecosystems') return ++calls === 1 ? {status: 500, json: {}} : {json: []}
  })
  const retry = page.locator(packages('error') + ' button')
  await retry.waitFor()
  const link = await page.locator(card).elementHandle()
  await link.focus()
  assert.equal(calls, 1)
  await retry.evaluate(button => button.click())
  await page.locator(packages('empty')).waitFor({state: 'attached'})
  assert.equal(calls, 2)
  assert.ok(await link.evaluate(el => el.isConnected && document.activeElement === el))
})

test('late package summary cannot replace another session’s counts', async t => {
  let user = 'alpha', release
  const gate = new Promise(resolve => { release = resolve })
  const page = await open(t, async p => {
    if (p === '/api/v1/me') return {json: {name: user, kind: 'user'}}
    if (p === '/api/v1/projects') return {json: [{name: user}]}
    if (p === '/api/v1/ecosystems') {
      const count = user === 'alpha' ? 12345 : 67890
      if (count === 12345) await gate
      return {json: [{id: 'go', packages: count, versions: count, vulnerable: 0}]}
    }
  })
  try {
    await page.locator('#app .card[href="#/projects/alpha"]').waitFor()
    user = 'beta'
    await page.evaluate(() => window.dispatchEvent(new StorageEvent('storage',
      {key: 'anchorage.authEpoch', storageArea: localStorage, newValue: 'beta'})))
    await page.locator('#app .card[href="#/projects/beta"]').waitFor()
    await page.locator(packages('ready')).waitFor()
  } finally { release() }
  await page.waitForLoadState('networkidle')
  assert.match(await page.locator('#app .fmt-go .eco-v').innerText(), /^67890/)
  assert.doesNotMatch(await page.locator('body').innerText(), /12345|alpha/)
})
