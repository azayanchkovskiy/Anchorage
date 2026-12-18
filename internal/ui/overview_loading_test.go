package ui

import "testing"

func TestOverviewLoading(t *testing.T) {
	got := runNode(t, jsDecls(t, "loadNav", "loadProjectNav", "loadOverviewEcosystems", "updateEcosystemCounts", "loadDocs", "viewOverview", "boot", "preloadNav", "parseHash", "ecosystemList", "const ECOSYSTEMS")+`
const assert=require("node:assert/strict");
let sessionGeneration=0, live=true, cards=[], body, docs, eco, attempts=0;
const noop=()=>{}, setupShell=noop,syncLang=noop,loadAuth=noop,loadSession=noop,
  location={hash:'#/'}, window={addEventListener:noop},state={me:{},route:{query:new URLSearchParams()}},
  applyGate=noop,gated=()=>false,renderSidebar=noop,docsLangQuery=()=>'',setTitle=noop,
  pageHead=noop,loading=noop,canCreateProjects=()=>false,serviceProjects=()=>state.projects,
  packageRepos=()=>[],statsSection=noop,integrationsSection=noop,fmtBytes=noop,
  groupedProjects=projects=>[{projects}],sectionHead=()=>({firstChild:{}}),
  projectCard=p=>cards.push(p.name),ecoTiles=list=>list,ecosystemHref=id=>'#/packages/'+id,nPackages=String,
  $=id=>id==='sb-nav'?nav:null;
let count={textContent:'42',remove(){count=null}};
const link={setAttribute(k,v){this[k]=v},querySelector(){return count},append(el){count={textContent:el.children[0],remove(){count=null}}}};
const nav={querySelector:q=>q.includes('/go"')?link:null};
function h(tag,attrs,...children){
  const node={tag,attrs,children,dataset:{},append(...a){this.children.push(...a)}};
  if(attrs?.['aria-labelledby']==='ov-pkg') body=node;
  return node;
}
function clear(node){node.children=[];return node}
function api(method,path){
  if(path==='/ui/docs')return new Promise(resolve=>docs=resolve);
  if(path.endsWith('/ecosystems')){attempts++;return new Promise((resolve,reject)=>eco={resolve,reject})}
  return Promise.resolve(path.endsWith('/projects')?[{name:'project'}]:[]);
}
const ctx={alive:()=>live, render:noop},route=()=>viewOverview(ctx);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
async function main(){
  const start=boot();await tick();
  assert.deepEqual(cards,['project']);
  assert.equal(attempts,1);
  await start;
  const panel=body.children.at(-1);
  assert.equal(panel.dataset.overviewPackages,'loading');
  eco.reject(new Error('500'));await tick();
  assert.equal(panel.dataset.overviewPackages,'error');
  assert.equal(state.ecosystems,null);
  assert.equal(attempts,1);
  panel.children[0].children.find(el=>el.tag==='button').attrs.onclick();
  assert.equal(attempts,2);
  eco.resolve([]);await tick();
  assert.equal(panel.dataset.overviewPackages,'empty');
  assert.deepEqual(state.ecosystems,[]);
  assert.equal(count,null);
  assert.equal(link['aria-label'],'Go');
  assert.deepEqual(cards,['project']);
  live=false;
  docs([{slug:'stale'}]);await tick();
  assert.ok(!state.docs);
  live=true;
  for(const n of [12,0]){
    await route();
    eco.resolve([{id:'go',packages:n}]);await tick();
    assert.equal(body.children.at(-1).dataset.overviewPackages,'ready');
    assert.equal(count.textContent,String(n));
    assert.equal(link['aria-label'],'Go, '+n);
  }
  for(const mode of ['route','session']){
    live=true;
    await route();
    if(mode==='route')live=false;else sessionGeneration++;
    eco.resolve([{id:'go',packages:10}]);await tick();
    assert.equal(state.ecosystems,null);
    assert.equal(body.children.at(-1).dataset.overviewPackages,'loading');
  }
}
main().then(()=>console.log('done')).catch(e=>{console.error(e);process.exitCode=1});
`)
	if got != "done\n" {
		t.Fatal("overview test did not finish")
	}
}
