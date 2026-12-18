package ui

import "testing"

func TestPageNavDefersSummary(t *testing.T) {
	got := runNode(t, jsDecls(t, "preloadNav", "parseHash")+`
const assert=require("node:assert/strict");
const gated=()=>false;
let requests=[];
async function loadNav(){requests.push('full')}
async function loadProjectNav(ctx,deferCounts){requests.push(deferCounts?'projects':'full')}
async function main(){
 for(const h of ['#/search?q=pkg','#/packages/python','#/projects/demo/packages'])await preloadNav(h);
 await preloadNav('#/packages/repos');
 await preloadNav('#/packages');
 await preloadNav('#/admin/users');
 assert.deepEqual(requests,['projects','projects','projects','full']);
 process.stdout.write('ok')
}
main().catch(e=>{console.error(e);process.exitCode=1});
`)
	if got != "ok" {
		t.Fatal(got)
	}
}
