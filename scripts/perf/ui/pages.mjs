import { readFileSync } from 'node:fs'
import { launchLocal } from './run.mjs'

const routes = {
  search: ['#/search?q=pkg', '/api/v1/search', 100],
  project: ['#/projects/perf-0000/packages', '/api/v1/projects/perf-0000/artifacts', 100],
  catalog: ['#/packages/python', '/api/v1/ecosystems/python/packages', 48],
}

async function wave({origin, tokens, scenario}) {
  if (!Object.hasOwn(routes, scenario) || !Array.isArray(tokens) || ![1, 10].includes(tokens.length)) throw Error('input')
  const [route, path, count] = routes[scenario]
  const browser = await launchLocal(origin)
  try {
    const pages = await Promise.all(tokens.map(async value => {
      const context = await browser.newContext({serviceWorkers: 'block'})
      await context.addCookies([{name: 'anchorage_session', value, url: origin + '/', httpOnly: true, sameSite: 'Strict'}])
      const page = await context.newPage()
      page.setDefaultTimeout(90000)
      return page
    }))
    return await Promise.all(pages.map(async (page, client) => {
      let failed = false
      page.on('pageerror', () => { failed = true })
      page.on('response', r => { if (new URL(r.url()).pathname.startsWith('/api/v1/') && !r.ok()) failed = true })
      const response = await page.goto(origin + '/' + route, {waitUntil:'domcontentloaded'})
      if (!response?.ok()) throw Error('navigation')
      await page.waitForFunction(count => {
        const rows = document.querySelectorAll('#app .table-wrap tbody tr:not(.detail)')
        return rows.length === count && rows[0].checkVisibility() && rows[0].textContent.includes('pkg-')
      }, count)
      const result = await page.evaluate(async path => {
        await new Promise(resolve => requestAnimationFrame(() => resolve()))
        const entries = performance.getEntriesByType('resource').filter(e => new URL(e.name).pathname === path)
        if (entries.length !== 1) throw Error('request count')
        const [r] = entries
        return {start: performance.timeOrigin, ready: performance.now(), api:r.duration, bytes:r.decodedBodySize}
      }, path)
      await page.waitForFunction(() => performance.getEntriesByType('resource').some(e => new URL(e.name).pathname === '/api/v1/ecosystems' && e.responseEnd > 0))
      if (failed) throw Error('client error')
      return {client,...result}
    }))
  } finally { await browser.close() }
}
try {
  process.stdout.write(JSON.stringify(await wave(JSON.parse(readFileSync(0,'utf8')))))
} catch(e) { process.stderr.write(e.name + ': ' + e.message.split('\n')[0].slice(0,120));process.exitCode = 1 }
