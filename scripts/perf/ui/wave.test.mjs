import { test } from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'

async function run(input) {
  const proc = spawn(process.execPath, [fileURLToPath(new URL('wave.mjs', import.meta.url))], {timeout: 20000})
  let stdout = '', stderr = ''
  proc.stdout.on('data', chunk => { stdout += chunk })
  proc.stderr.on('data', chunk => { stderr += chunk })
  proc.stdin.end(JSON.stringify(input))
  const [code] = await once(proc, 'close')
  assert.doesNotMatch(stdout + stderr, /private-token/)
  return {code, stdout, stderr}
}

async function fixture(t, count, status = 200) {
  const pending = [], cookies = new Set()
  const server = createServer((req, res) => {
    if (req.url === '/') {
      pending.push(res)
      if (pending.length === count) {
        for (const page of pending) {
          page.writeHead(200, {'Content-Type': 'text/html'}).end(`
            <main id="app"><a class="card" href="#/projects/perf-0000"><span class="name">perf-0000</span></a><section></section></main>
            <script>
              if (document.cookie) throw Error('unexpected JavaScript-readable cookie')
              fetch('/api/v1/ecosystems').then(r => r.text()).then(() => {
                setTimeout(() => document.querySelector('section').dataset.overviewPackages = 'empty', 200)
              })
            </script>`)
        }
      }
    } else if (req.url === '/api/v1/ecosystems') {
      cookies.add(req.headers.cookie)
      res.writeHead(status).end('[]')
    } else res.writeHead(204).end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const origin = 'http://127.0.0.1:' + server.address().port
  const tokens = Array.from({length: count}, (_, i) => 'private-token-' + i)
  return {cookies, input: {origin, tokens, count: 1}}
}

for (const n of [1, 10]) {
  test('concurrent cold overview for ' + n + ' isolated sessions', async t => {
    const {cookies, input} = await fixture(t, n)
    const start = Date.now()
    const {code, stdout, stderr} = await run(input)
    assert.equal(code, 0, stderr)
    assert.deepEqual(cookies, new Set(input.tokens.map(v => 'anchorage_session=' + v)))
    const rows = JSON.parse(stdout)
    assert.equal(rows.length, n)
    rows.forEach((row, i) => {
      assert.equal(row.client, i)
      assert.equal(row.requests['/api/v1/ecosystems'], 1)
      assert.ok(row.start_ms >= start && row.start_ms <= Date.now())
      assert.ok(row.cards_ms > 0 && row.packages_ms >= 200 && row.cards_ms < row.packages_ms)
    })
  })
}

test('rejects failed API calls without publishing partial results', async t => {
  const {input} = await fixture(t, 1, 500)
  const {code, stdout} = await run(input)
  assert.equal(code, 1)
  assert.equal(stdout, '')
})

test('rejects nonlocal origins and unsupported wave sizes', async () => {
  for (const input of [
    {origin: 'http://example.test:1234', tokens: ['private-token'], count: 1},
    {origin: 'http://127.0.0.1:1234', tokens: ['private-token', 'other'], count: 1},
  ]) {
    const {code, stdout, stderr} = await run(input)
    assert.equal(code, 1)
    assert.equal(stdout + stderr, '')
  }
})
