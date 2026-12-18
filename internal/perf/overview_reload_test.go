package perf

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOverviewReload(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_OVERVIEW") != "reload" {
		t.Skip("requires local Docker and Chromium")
	}
	ctx := t.Context()
	arms := map[string]*bench{}
	for _, arm := range []string{"C", "D"} {
		arms[arm] = overviewBench(t, Dataset{100, 100000, "uniform", 1729}, arm)
	}
	root, err := command(ctx, "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(filepath.Dir(arms["C"].stack.dir), "reload-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("results:", dir)
	for i, arm := range []string{"C", "D", "D", "C", "D", "C", "C", "D"} {
		b := arms[arm]
		if err := Restore(ctx, b.stack, b.fixture); err != nil {
			t.Fatal(err)
		}
		user, pw := fixtureCredentials(b.stack, "admin")
		data, err := json.Marshal(map[string]string{"origin": b.stack.URL, "username": user, "password": pw})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-e", reloadScript)
		cmd.Dir = filepath.Join(root, "scripts", "perf", "ui")
		cmd.Env = localEnv()
		cmd.Stdin = bytes.NewReader(data)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]float64
		if json.Unmarshal(out, &rows) != nil || len(rows) != 3 {
			t.Fatal("missing reload results")
		}
		for _, row := range rows {
			for _, key := range []string{"projects", "groups", "ecosystems", "cards", "packages"} {
				if row[key] <= 0 {
					t.Fatal("missing timing", key)
				}
			}
		}
		name := arm + string(rune('1'+i))
		t.Log(name)
		if err := saveJSON(filepath.Join(dir, name+".json"), rows); err != nil {
			t.Fatal(err)
		}
	}
}

const reloadScript = `
import {launchLocal,waitReady} from './run.mjs'
import {readFileSync} from 'node:fs'
const input=JSON.parse(readFileSync(0,'utf8'))
const browser=await launchLocal(input.origin)
try{
 const page=await browser.newPage({serviceWorkers:'block'})
 await page.goto(input.origin+'/#/login',{waitUntil:'domcontentloaded'})
 await page.locator('form.login [autocomplete=username]').fill(input.username)
 await page.locator('form.login [autocomplete=current-password]').fill(input.password)
 await page.locator('form.login [type=submit]').click()
 await waitReady(page,'packages_ready',{count:100})
 const rows=[]
 for(let i=0;i<3;i++){
  await page.reload({waitUntil:'domcontentloaded'})
  const [cards,packages]=await Promise.all(['overview','packages_ready'].map(k=>waitReady(page,k,{count:100})))
  const timing=await page.evaluate(()=>{
   const row={}
   for(const name of ['projects','groups','ecosystems','me','systeminfo']){
    const entries=performance.getEntriesByName(location.origin+'/api/v1/'+name)
    if(entries.length!==1)throw Error('wrong request count')
    row[name]=entries[0].responseEnd
    row[name+'_start']=entries[0].startTime
   }
   return row
  })
  rows.push({cards,packages,...timing})
 }
 console.log(JSON.stringify(rows))
}finally{await browser.close()}
`
