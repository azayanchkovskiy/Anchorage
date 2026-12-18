import { readFileSync } from 'node:fs'
import { launchLocal } from './run.mjs'
import assert from 'node:assert/strict'

const { origin, token } = JSON.parse(readFileSync(0,'utf8'))
const browser = await launchLocal(origin)
try {
  const context = await browser.newContext({serviceWorkers:'block'})
  await context.addCookies([{name:'anchorage_session',value:token,url:origin+'/',httpOnly:true,sameSite:'Strict'}])
  const page = await context.newPage()
  const errors = []
  const counts = new Map()
  page.on('pageerror', () => errors.push('script'))
  page.on('response', r => {
    const url = new URL(r.url())
    if (!url.pathname.startsWith('/api/v1/')) return
    if (!r.ok()) errors.push('status')
    counts.set(url.pathname, (counts.get(url.pathname)||0)+1)
  })
  const path = '/api/v1/ecosystems/python/packages'
  const response = page.waitForResponse(r => new URL(r.url()).pathname === path)
  await page.goto(origin+'/#/packages/python?view=grid')
  const compact = await response
  assert.equal(new URL(compact.url()).searchParams.get('summary'),'1')
  const {items} = await compact.json()
  assert.equal(items.length,48)
  assert.ok(items.every(item=>item.older.length===0 && item.versions_count>1))
  const card = page.locator('#app .pkg-card').first()
  const button = card.locator('.pkg-older > button')
  await button.waitFor()
  const detail = path+'/'+items[0].name
  assert.equal(counts.get(detail),undefined)
  await button.click()
  await card.locator('.older-l li').first().waitFor()
  await button.click()
  await button.click()
  assert.equal(counts.get(detail),1)
  assert.equal(counts.get('/api/v1/ecosystems'),1)
  await page.locator('#app input[type=search]').first().fill('pkg-042')
  await page.waitForFunction(()=>document.querySelectorAll('#app .pkg-card').length===1 && document.querySelector('#app .pkg-name')?.textContent==='pkg-042')
  assert.deepEqual(errors,[])
  process.stdout.write('ok')
} finally { await browser.close() }
