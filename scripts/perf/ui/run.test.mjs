import { createServer } from 'node:http'
import { once } from 'node:events'
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { waitReady, classify, validateOrigin, launchLocal, observe } from './run.mjs'

let browser
before(async () => { browser = await chromium.launch() })
after(async () => { await browser.close() })

const link = '<a class="card" href="#/projects/perf-0000"><span class="name">perf-0000</span></a>'
const row = '<a class="repo-link" href="#/projects/perf-0000/images/image">image</a>'
const empty = '<div class="state"><a href="#/projects/perf-0000/howto">instructions</a></div>'
const project = '<nav class="tabs"><a class="active" href="#/projects/perf-0000/images">images</a><a href="#/projects/perf-0000/members">members</a></nav>'

async function open(t, html, hash = '#/') {
  const page = await browser.newPage()
  t.after(() => page.close())
  await page.setContent('<main id="app">' + html + '</main>')
  await page.evaluate(hash => { location.hash = hash }, hash)
  return page
}

test('a heading alone cannot finish before data arrives after 500ms', async t => {
  const page = await open(t, '<h1>Overview</h1>')
  await page.evaluate(html => {
    window.perfClick = performance.now()
    setTimeout(() => document.querySelector('main').innerHTML = html, 500)
  }, link)
  const elapsed = await waitReady(page, 'overview', {count: 1})
  assert.ok(elapsed >= 500, String(elapsed))
})

test('old project and empty state do not count as a populated project', async t => {
  const page = await open(t, project + row.replace('0000', '0001') + empty, '#/projects/perf-0000/images')
  await assert.rejects(waitReady(page, 'project', {}, 150), /Timeout/)
  await page.evaluate(html => document.querySelector('main').insertAdjacentHTML('beforeend', html), row)
  await waitReady(page, 'project', {})
})

test('empty image list requires the matching empty state and enabled action', async t => {
  const page = await open(t, project, '#/projects/perf-0000/images')
  await assert.rejects(waitReady(page, 'project', {empty: true}, 150), /Timeout/)
  await page.evaluate(html => document.querySelector('main').insertAdjacentHTML('beforeend', html), empty)
  await waitReady(page, 'project', {empty: true})
})

test('a failed API and wrong project count invalidate the result', async t => {
  const page = await open(t, link)
  await assert.rejects(waitReady(page, 'overview', {count: 2}, 150), /Timeout/)
  await page.evaluate(() => document.querySelector('main').insertAdjacentHTML('beforeend', '<div class="state error">API error</div>'))
  await assert.rejects(waitReady(page, 'overview', {count: 1}), /ui_error/)
})

test('an unfinished background request does not block a ready overview', async t => {
  const page = await open(t, link)
  let release
  const blocked = new Promise(resolve => { release = resolve })
  await page.route('http://127.0.0.1:1234/stats', async route => {
    await blocked
    await route.abort().catch(() => {})
  })
  const pending = page.waitForRequest('http://127.0.0.1:1234/stats')
  await page.evaluate(() => { fetch('http://127.0.0.1:1234/stats').catch(() => {}) })
  await pending
  try { await waitReady(page, 'overview', {count: 1}, 1000) } finally { release() }
})

test('only loopback stack origins and known route templates', () => {
  validateOrigin('http://127.0.0.1:53217')
  for (const url of ['https://example.com', 'http://localhost:3333', 'http://127.0.0.1:3333/?password=abc', 'http://user@127.0.0.1:3333']) {
    assert.throws(() => validateOrigin(url))
  }
  assert.equal(classify('/api/v1/projects/private/repositories'), '/api/v1/projects/:name/repositories')
  assert.equal(classify('/api/v1/unknown/private'), 'other')
})


test('the browser caches files and bypasses the rejecting proxy only for its stack', async t => {
  let fetches = 0
  let escaped = false
  async function serve(handler) {
    const server = createServer(handler)
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => { server.closeAllConnections(); server.close() })
    return 'http://127.0.0.1:' + server.address().port
  }
  const origin = await serve((req, res) => {
    if (req.url === '/ui/static/fixture') fetches++
    res.setHeader('Cache-Control', 'max-age=3600')
    res.end('local')
  })
  const other = await serve((req, res) => {
    escaped = true
    res.end('forbidden')
  })
  const local = await launchLocal(origin)
  t.after(() => local.close())
  const page = await local.newPage()
  await page.goto(origin)
  const monitor = await observe(page)
  const sample = {requests: {}}
  await monitor.start(sample)
  const results = await page.evaluate(async other => {
    const get = async url => fetch(url).then(r => r.text()).catch(() => null)
    return [await get('/ui/static/fixture'), await get('/ui/static/fixture'), await get(other), await get('https://outside.invalid')]
  }, other)
  assert.deepEqual(results, ['local', 'local', null, null])
  await monitor.finish()
  assert.equal(sample.requests['logical:static'], 2)
  assert.equal(sample.requests.static, 1)
  assert.equal(fetches, 1)
  assert.equal(escaped, false)
})

test('late failures stay with their original step and lost API requests fail', async t => {
  let release
  const blocked = new Promise(resolve => { release = resolve })
  const server = createServer(async (req, res) => {
    if (req.url === '/api/v1/stats/overview') {
      await blocked
      res.writeHead(500).end()
    } else if (req.url === '/api/v1/projects') {
      req.socket.destroy()
    } else {
      res.end('local')
    }
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const page = await browser.newPage()
  t.after(() => page.close())
  await page.goto('http://127.0.0.1:' + server.address().port)
  const monitor = await observe(page)
  const overview = {requests: {}}
  const project = {requests: {}}
  const lost = {requests: {}}
  await monitor.start(overview)
  const pending = once(server, 'request')
  await page.evaluate(() => { window.done = fetch('/api/v1/stats/overview').then(r => r.text()) })
  await pending
  await monitor.start(project)
  release()
  await page.evaluate(() => window.done)
  await monitor.start(lost)
  await page.evaluate(() => fetch('/api/v1/projects').catch(() => null))
  await monitor.finish()
  assert.equal(overview.status, 500)
  assert.equal(overview.error, 'ui_http')
  assert.equal(project.error, undefined)
  assert.equal(lost.error, 'ui_network')
})

const tiles = ['php', 'go', 'python', 'node', 'terraform'].map(id =>
  '<a class="eco-tile" href="#/packages/' + id + '"><span class="eco-v">0<span> packages</span></span></a>').join('')

test('overview records cards before delayed counters using a common start', async t => {
  const page = await open(t, link + '<section data-overview-packages="loading"></section>')
  await page.evaluate(html => {
    window.perfClick = performance.now()
    setTimeout(() => {
      const area = document.querySelector('section')
      area.innerHTML = html
      area.dataset.overviewPackages = 'ready'
    }, 500)
  }, tiles)
  const [cards, packages] = await Promise.all(['overview', 'packages_ready'].map(step => waitReady(page, step, {count: 1}, 2000)))
  assert.ok(cards < 500 && packages >= 500, JSON.stringify({cards, packages}))
})

test('package readiness requires actual counters or confirmed emptiness and the current project', async t => {
  const page = await open(t, link + '<section></section>')
  const check = () => waitReady(page, 'packages_ready', {count: 1}, 200)
  const update = (state, html) => page.evaluate(({state, html}) => {
    const area = document.querySelector('section')
    if (state) area.dataset.overviewPackages = state
    area.innerHTML = html
  }, {state, html})
  await assert.rejects(check(), /Timeout/)
  await update('', tiles.replace('>0<', '>—<'))
  await assert.rejects(check(), /Timeout/)
  await update('', tiles)
  await check()
  await update('loading', tiles)
  await assert.rejects(check(), /Timeout/)
  await update('ready', '')
  await assert.rejects(check(), /Timeout/)
  await update('error', '')
  await assert.rejects(check(), /ui_error/)
  await update('empty', '')
  await check()
  await page.evaluate(() => { document.querySelector('.card .name').textContent = 'perf-9999' })
  await assert.rejects(check(), /Timeout/)
})
