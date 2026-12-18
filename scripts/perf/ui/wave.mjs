import { readFileSync } from 'node:fs'
import { launchLocal, observe, waitReady } from './run.mjs'

async function wave({origin, tokens, count}) {
  if (!Array.isArray(tokens) || ![1, 10].includes(tokens.length) ||
      !tokens.every(token => typeof token === 'string' && token.length > 0) ||
      !Number.isSafeInteger(count) || count < 1) throw new Error('invalid_wave')
  const browser = await launchLocal(origin)
  try {
    const clients = await Promise.all(tokens.map(async (value, client) => {
      const context = await browser.newContext({serviceWorkers: 'block'})
      await context.addCookies([{name: 'anchorage_session', value, url: origin + '/', httpOnly: true, sameSite: 'Strict'}])
      const page = await context.newPage()
      page.setDefaultTimeout(90000)
      const sample = {requests: {}}
      page.on('pageerror', () => { sample.error = 'ui_error' })
      const monitor = await observe(page)
      await monitor.start(sample)
      return {page, client, sample, monitor}
    }))
    const rows = await Promise.all(clients.map(async ({page, client, sample}) => {
      const response = await page.goto(origin + '/#/', {waitUntil: 'domcontentloaded'})
      if (!response?.ok() || page.url() !== origin + '/#/') throw new Error('invalid_navigation')
      const [cards_ms, packages_ms, start_ms] = await Promise.all([
        waitReady(page, 'overview', {count}),
        waitReady(page, 'packages_ready', {count}),
        page.evaluate(() => performance.timeOrigin),
      ])
      return {client, cards_ms, packages_ms, requests: sample.requests, start_ms}
    }))
    await Promise.all(clients.map(({monitor}) => monitor.finish()))
    if (clients.some(({sample}) => sample.error)) throw new Error('wave_failed')
    return rows
  } finally {
    await browser.close()
  }
}

try {
  const rows = await wave(JSON.parse(readFileSync(0, 'utf8')))
  process.stdout.write(JSON.stringify(rows) + '\n')
} catch {
  process.exitCode = 1
}
