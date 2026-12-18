import { createServer } from 'node:http'
import { once } from 'node:events'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright'
import { readFileSync } from 'node:fs'

export function validateOrigin(origin) {
  const url = new URL(origin)
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== origin) {
    throw new Error('invalid_origin')
  }
}

export function classify(path) {
  if (/^\/api\/v1\/(auth\/login|systeminfo|me|projects|groups|ecosystems|stats\/(overview|integrations)|roles)$/.test(path)) return path
  const project = path.match(/^\/api\/v1\/projects\/[^/]+(\/(?:repositories|members|group-members))?$/)
  if (project) return '/api/v1/projects/:name' + (project[1] || '')
  if (path === '/ui/docs') return path
  if (path.startsWith('/ui/static/')) return 'static'
  return 'other'
}

export async function waitReady(page, step, {count, empty, write}, timeout = 90000) {
  const handle = await page.waitForFunction(({step, count, empty, write}) => {
    const app = document.querySelector('#app')
    if (!app) return false
    const action = selector => {
      const el = app.querySelector(selector)
      return el && el.checkVisibility() && el.getClientRects().length && !el.matches(':disabled,[aria-disabled=true]')
    }
    if (app.querySelector('.state.error, .inline-error:not(:empty)')) throw new Error('ui_error')
    const project = '#/projects/perf-0000'
    if (['project', 'images', 'reopen'].includes(step)) {
      if (location.hash !== project + '/images' || !action('.tabs a.active[href="' + project + '/images"]') ||
          !action('.tabs a[href="' + project + '/members"]')) return false
      if (!empty) return !!action('a.repo-link[href="' + project + '/images/image"]')
      return !!(action('.state a[href="' + project + '/howto"]') || (write && action('a.repo-link[href="' + project + '/images/bench"]')))
    }
    if (step === 'tab') {
      return location.hash === project + '/members' && !!action('.tabs a.active[href="' + project + '/members"]') &&
        !!action('.crumbs a[href="#/"]') && [...app.querySelectorAll('tbody tr td:first-child')].some(td => td.textContent.trim() === 'admin' && td.checkVisibility())
    }
    if (step === 'packages_ready') {
      const state = app.querySelector('[data-overview-packages]')?.dataset.overviewPackages
      if (state === 'error') throw new Error('ui_error')
      if (state !== 'empty') {
        if (state !== undefined && state !== 'ready') return false
        for (const id of ['php', 'go', 'python', 'node', 'terraform']) {
          const value = app.querySelector('.eco-tile[href="#/packages/' + id + '"] .eco-v')
          if (!value?.checkVisibility() || !/^\d+$/.test(value.firstChild?.textContent.trim())) return false
        }
      }
    }
    return location.hash === '#/' && app.querySelectorAll('a.card[href^="#/projects/"]').length === count &&
      !!action('a.card[href="' + project + '"]') && app.querySelector('a.card[href="' + project + '"] .name')?.textContent === 'perf-0000'
  }, {step, count, empty, write}, {timeout})
  await handle.dispose()
  return page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => resolve(performance.now() - (window.perfClick || 0)))))
}

export async function launchLocal(origin) {
  validateOrigin(origin)
  const proxy = createServer((req, res) => res.writeHead(403).end())
  proxy.on('connect', (req, socket) => socket.destroy())
  proxy.on('upgrade', (req, socket) => socket.destroy())
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  const close = () => {
    proxy.closeAllConnections()
    proxy.close()
  }
  try {
    const browser = await chromium.launch({args: [
      '--disable-background-networking',
      '--disable-quic',
      '--proxy-server=http://127.0.0.1:' + proxy.address().port,
      '--proxy-bypass-list=<-loopback>;' + origin,
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    ]})
    browser.once('disconnected', close)
    return browser
  } catch (error) {
    close()
    throw error
  }
}

export async function observe(page) {
  const cdp = await page.context().newCDPSession(page)
  const pending = new Map()
  let current
  function fail(sample, error, status = 0) {
    if (!sample.error) Object.assign(sample, {error, status})
  }
  function count(sample, key) {
    sample.requests[key] = (sample.requests[key] || 0) + 1
  }
  function lost(entry, cancelled) {
    if (!entry || !entry.api) return
    if (cancelled && entry.key.startsWith('/api/v1/stats/')) {
      count(entry.sample, 'cancelled:' + entry.key)
    } else {
      fail(entry.sample, 'ui_network')
    }
  }
  cdp.on('Network.requestWillBeSent', ({requestId, request}) => {
    if (!current) return
    const path = new URL(request.url).pathname
    const key = classify(path)
    count(current, 'logical:' + key)
    count(current, key)
    pending.set(requestId, {sample: current, key, api: path.startsWith('/api/')})
  })
  function cached(id) {
    const entry = pending.get(id)
    if (!entry || entry.cached) return
    entry.cached = true
    entry.sample.requests[entry.key]--
  }
  cdp.on('Network.requestServedFromCache', e => cached(e.requestId))
  cdp.on('Network.responseReceived', ({requestId, response}) => {
    if (response.fromDiskCache || response.fromPrefetchCache) cached(requestId)
    const entry = pending.get(requestId)
    if (entry?.api && response.status >= 400) fail(entry.sample, 'ui_http', response.status)
  })
  cdp.on('Network.loadingFinished', e => pending.delete(e.requestId))
  cdp.on('Network.loadingFailed', e => {
    lost(pending.get(e.requestId), e.canceled)
    pending.delete(e.requestId)
  })
  await cdp.send('Network.enable')
  return {
    async start(sample) {
      await cdp.send("Runtime.evaluate", {expression: "true"})
      current = sample
    },
    async finish() {
      await cdp.detach()
      for (const entry of pending.values()) lost(entry, true)
    },
  }
}

async function run(input) {
  const browser = await launchLocal(input.origin)
  try {
    for (let i = 0; i < input.repeats; i++) {
      const context = await browser.newContext({serviceWorkers: 'block'})
      const page = await context.newPage()
      page.setDefaultTimeout(90000)
      await page.goto(input.origin + '/#/login', {waitUntil:'domcontentloaded'})
      await page.locator('form.login [autocomplete=username]').fill(input.username)
      await page.locator('form.login [autocomplete=current-password]').fill(input.password)
      const monitor = await observe(page)
      const samples = []
      async function measure(step, selector) {
        const sample = {scenario: 'ui.' + step, requests: {}, start_ns: Date.now() * 1e6, status: 200}
        await monitor.start(sample)
        samples.push(sample)
        try {
          if (selector) {
            await page.evaluate(() => document.addEventListener('click', () => { window.perfClick = performance.now() }, {once: true, capture: true}))
            await page.locator(selector).click()
          } else {
            await page.reload({waitUntil:'domcontentloaded'})
          }
          const record = async (target, key) => {
            target.duration_ns = Math.round(await waitReady(page, key, input) * 1e6)
          }
          if (input.overviewTiming && ['login', 'overview', 'return'].includes(step)) {
            const scenario = step === 'overview' ? 'ui.packages_ready' : sample.scenario + '_packages_ready'
            const packages = {scenario, requests: {}, start_ns: sample.start_ns, status: 200}
            samples.push(packages)
            await Promise.all([record(sample, step), record(packages, 'packages_ready')])
          } else {
            await record(sample, step)
          }
        } catch (err) {
          for (const target of samples.slice(samples.indexOf(sample))) {
            if (target.duration_ns) continue
            if (!target.error) {
              target.error = err.name === 'TimeoutError' ? 'ui_timeout' : 'ui_error'
              target.status = 0
            }
            target.duration_ns = Math.max(1, Date.now() * 1e6 - target.start_ns)
          }
          throw err
        }
        if (sample.error) throw new Error(sample.error)
      }
      try {
        await measure('login', 'form.login [type=submit]')
        await measure('overview')
        await measure('project', '#app a.card[href="#/projects/perf-0000"]')
        await measure('tab', '#app .tabs a[href="#/projects/perf-0000/members"]')
        await measure('images', '#app .tabs a[href="#/projects/perf-0000/images"]')
        await measure('return', '#app .crumbs a[href="#/"]')
        await measure('reopen', '#app a.card[href="#/projects/perf-0000"]')
      } finally {
        await monitor.finish()
        for (const sample of samples) process.stdout.write(JSON.stringify(sample) + '\n')
      }
      if (samples.some(s => s.error)) throw new Error('ui_error')
      await context.close()
    }
  } finally {
    await browser.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await run(JSON.parse(readFileSync(0, 'utf8')))
  } catch {
    process.exitCode = 1
  }
}
