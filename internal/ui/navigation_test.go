package ui

import "testing"

func TestNavigationRequests(t *testing.T) {
	got := runNode(t, jsDecls(t, "refreshEcosystems", "resetNavigation", "nextSession", "preloadNav", "apiRaw", "api", "cloneData", "loadNav", "loadProjectNav", "loadOverviewEcosystems", "updateEcosystemCounts", "loadSession", "parseHash", "retryAll", "boot", "onAuthEpoch", "viewLogin", "viewSso", "logout", "endSession", "viewOverview")+`
const assert = require('node:assert/strict');
const state = {me:null, auth:null, route:{query:new URLSearchParams()}};
const handlers = {}, location = {hash:'', replace(hash){this.hash=hash}};
const history = {replaceState(a,b,hash){location.hash=hash}};
const window = {addEventListener(key,fn){handlers[key]=fn}};
const localStorage={}, AUTH_EPOCH_KEY='epoch', inflightGets = new Map();
const noop = ()=>{}, setupShell=noop,syncLang=noop,loadAuth=()=>null,loadDocs=noop,applyGate=noop,
  gated=()=>false,renderVersion=noop,renderUserbox=noop,forgetProjectData=noop,bumpAuthEpoch=noop,
  setTitle=noop,pageHead=noop,loading=noop,$=noop,clear=()=>({append:noop}),uid=noop,brandMark=noop,
  loginRequired=()=>false,robotTemplate=noop,inRobotNamespace=()=>false,saveAuth=v=>state.auth=v,
  humanStatus=noop,toast=noop,errText=String,fetch=async()=>({ok:true});
class ApiError extends Error {constructor(status){super(); this.status=status}}
let sessionGeneration=0, form, user='A', renderSeq=0, calls=[], sidebar=[], pending=[];
function h(tag,attrs) {
  if(tag==='form') form=attrs;
  return {append:noop,focus:noop,value:user,dataset:{},firstChild:{}};
}
function renderSidebar(){sidebar.push(JSON.stringify(state.projects||[]))}
let hold=false, failed=false, holdMe=false, deliverMe, offline=false, retry;
const makeCtx=()=>({render:noop}),errorState=(e,action)=>{retry=action};
async function request(method,path){
  const key=path.split('/').pop();
  const who=user;
  const response=(status=200)=>({status,ok:status===200,headers:{get:noop},text:async()=>JSON.stringify(key==='me'?{name:who}:[who])});
  if(key==='me' && offline) return response(503);
  if(key==='me' && holdMe) return new Promise(resolve=>deliverMe=()=>resolve(response()));
  if(key==='login' && failed) return response(401);
  if(['projects','groups','ecosystems'].includes(key)){
    calls.push(key);
    if(hold) return new Promise(resolve=>pending.push(status=>resolve(response(status))));
    await new Promise(resolve=>setImmediate(resolve));
  }
  return response();
}
const ctx={render:noop,alive:()=>true};
const serviceProjects=()=>state.projects,packageRepos=()=>[],canCreateProjects=()=>false,
  statsSection=noop,integrationsSection=noop,fmtBytes=noop,groupedProjects=()=>[],
  sectionHead=()=>h('div'),ecosystemList=()=>[],ecoTiles=noop;

async function route(){
  if(parseHash().path==='/'){
    await viewOverview(ctx);
    await new Promise(resolve=>setImmediate(resolve));
  }
  if(parseHash().path==='/login') viewLogin(ctx);
}
function once(){
  assert.deepEqual(calls.sort(),['ecosystems','groups','projects']);
  calls=[];
}
async function main(){
  await boot(); once();
  location.hash='#/?group=team'; await retryAll(); once();
  location.hash='#/projects/public'; await retryAll(); once();
  location.hash='#/'; await handlers.hashchange({type:'hashchange'}); once();
  location.hash='#/login'; state.me=null;
  viewLogin(ctx); failed=true; await form.onsubmit({preventDefault:noop});
  assert.equal(location.hash,'#/login'); assert.deepEqual(calls,[]);
  failed=false; await form.onsubmit({preventDefault:noop}); await route(); once();
  location.hash='#/login'; state.route.query.set('next','#/projects/demo'); viewLogin(ctx);
  await form.onsubmit({preventDefault:noop}); assert.equal(location.hash,'#/projects/demo'); once();
  state.route.query=new URLSearchParams({code:'x'.repeat(50)});
  await viewSso(ctx); await route(); once();
  hold=true;
  state.ecosystems=null;
  const abandoned=refreshEcosystems({alive:()=>false});
  assert.deepEqual(calls,['ecosystems']);calls=[];
  const oldSidebar=sidebar.length;
  pending.shift()();
  await abandoned;
  assert.equal(sidebar.length,oldSidebar);
  assert.equal(state.ecosystems,null);
  const leaving=refreshEcosystems({alive:()=>false});
  const project=refreshEcosystems(ctx);
  assert.deepEqual(calls,['ecosystems']);calls=[];
  pending.shift()();
  await Promise.all([leaving,project]);
  assert.deepEqual(state.ecosystems,['A']);
  assert.equal(sidebar.length,oldSidebar);
  const old=loadNav(), oldCounts=refreshEcosystems(ctx); once();
  user='B'; const changed=onAuthEpoch();
  await new Promise(resolve=>setImmediate(resolve)); once();
  sidebar=[];
  pending.splice(0,3).forEach((resolve,i)=>resolve(i===1?401:200));
  await Promise.all([old,oldCounts]);
  assert.notDeepEqual(state.ecosystems,['A']);
  assert.equal(state.me.name,'B');
  assert.ok(!sidebar.some(row=>row.includes('"A"')));
  const current=loadNav(); assert.deepEqual(calls,[]);
  pending.splice(0).forEach(resolve=>resolve());
  await Promise.all([changed,current]);
  for(const key of ['projects','groups','ecosystems']) assert.deepEqual(state[key],['B']);
  const beforeLogout=loadNav(); once();
  hold=false; user='anonymous'; await logout();
  pending.splice(0).forEach(resolve=>resolve()); await beforeLogout;
  assert.equal(state.me,null);
  assert.ok(!JSON.stringify(state.projects).includes('"B"'));
  delete handlers.hashchange;
  calls=[]; holdMe=true; user='A'; location.hash='#/login?next=%23%2Fprojects%2Fdemo';
  const starting=boot();
  await new Promise(resolve=>setImmediate(resolve));
  holdMe=false; user='B';
  await handlers.storage({key:AUTH_EPOCH_KEY,storageArea:localStorage});
  assert.equal(location.hash,'#/projects/demo');
  assert.equal(handlers.hashchange,route);
  deliverMe(); await starting; once();
  assert.equal(state.me.name,'B');
  assert.deepEqual(state.projects,['B']);
  offline=true;
  await handlers.storage({key:AUTH_EPOCH_KEY,storageArea:localStorage});
  assert.equal(state.me,null);
  assert.equal(state.projects,null);
  assert.equal(retry,retryAll);
  offline=false; user='C'; await retry(); once();
  assert.deepEqual(state.projects,['C']);
  delete handlers.hashchange;
  state.me=null; form=null; hold=true; location.hash='#/projects/demo';
  const direct=boot();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(state.me.name,'C');
  once(); hold=false;
  pending.splice(0).forEach((resolve,i)=>resolve(i===0?401:200));
  await direct;
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(state.me,null);
  assert.equal(location.hash,'#/login');
  assert.equal(handlers.hashchange,route);
  await handlers.hashchange({type:'hashchange'});
  assert.equal(typeof form.onsubmit,'function');
}
main().then(()=>console.log('done')).catch(e=>{console.error(e);process.exitCode=1});
`)
	if got != "done\n" {
		t.Fatal("navigation test did not finish")
	}
}
