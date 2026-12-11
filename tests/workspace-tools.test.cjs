const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

function environment() {
  const nodes = new Map(), listeners = {};
  function element() {
    return {hidden:false, style:{}, dataset:{}, handlers:{},
      setAttribute(){}, addEventListener(k, v){this.handlers[k] = v;},
      appendChild(){}, remove(){}, querySelector(){return {onclick:null};},
      closest(){return {before(){}};}};
  }
  const input = element(); input.value = ''; nodes.set('#chat-input', input);
  const sourceNode = {closest(s){return s === '#tab-body' ? {} : null;}};
  const selection = {anchorNode:{parentElement:sourceNode}, focusNode:{parentElement:sourceNode},
    toString:()=> 'Selected report conclusion', getRangeAt:()=>({getBoundingClientRect:()=>({left:50,bottom:100})})};
  const context = vm.createContext({
    S:{task:'workspace-A', tab:'reports', report:{name:'recon'}},
    TAB_META:{reports:{label:'Report'}}, enc:encodeURIComponent, esc:String,
    window:{getSelection:()=>selection,innerWidth:1000,innerHeight:700},
    document:{activeElement:null, createElement:element,
      body:{appendChild(el){nodes.set(el.id,el);}},
      getElementById(id){return nodes.get(id);}, addEventListener(k,v){listeners[k]=v;}},
    $:s=>nodes.get(s), switchTab(tab){context.S.tab=tab;},
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../rangers/desktop/ui/workspace-tools.js'),'utf8'),context);
  return {context,nodes,input};
}

test('selection captures report provenance and prepares an editable question',()=>{
  const {context,nodes,input}=environment();
  vm.runInContext('captureSelection()', context);
  const bar=nodes.get('selection-ai-bar');
  assert.equal(bar.hidden,false);
  bar.handlers.click({target:{closest:()=>({dataset:{ask:'explain'}})}});
  assert.equal(context.S.tab,'chat');
  vm.runInContext('applySelectionDraft()',context);
  assert.match(input.value,/解释/);
  const draft=vm.runInContext('selectionDraftForTask()',context);
  assert.equal(draft.source.report,'recon');
  assert.equal(draft.text,'Selected report conclusion');
  context.S.task='workspace-B';
  assert.equal(vm.runInContext('selectionDraftForTask()',context),null);
});

test('custom selection preserves an existing composed question and can be removed',()=>{
  const {context,nodes,input}=environment();
  input.value='My existing draft';
  vm.runInContext('captureSelection()', context);
  nodes.get('selection-ai-bar').handlers.click({target:{closest:()=>({dataset:{ask:'custom'}})}});
  vm.runInContext('applySelectionDraft()',context);
  assert.equal(input.value,'My existing draft');
  vm.runInContext('clearSelectionDraft()',context);
  assert.equal(vm.runInContext('selectionDraftForTask()',context),null);
});

test('quote selected in an old workspace cannot be transferred to another',()=>{
  const {context,nodes}=environment();
  vm.runInContext('captureSelection()',context);
  context.S.task='workspace-B';
  nodes.get('selection-ai-bar').handlers.click({target:{closest:()=>({dataset:{ask:'risk'}})}});
  assert.equal(vm.runInContext('selectionDraftForTask()',context),null);
});

test('HTTP send to AI carries both sides and traffic provenance into a draft', async()=>{
  const {context}=environment();
  context.S.tab='http';
  context.api=async()=>({method:'POST',url:'https://example.test/api',req_raw:'request body',resp_raw:'response body'});
  await vm.runInContext('sendHttpToAI("traffic-1")',context);
  const draft=vm.runInContext('selectionDraftForTask()',context);
  assert.equal(context.S.tab,'chat');
  assert.equal(draft.source.traffic_id,'traffic-1');
  assert.match(draft.text,/request body/);
  assert.match(draft.text,/response body/);
});

test('late HTTP response cannot overwrite a different workspace draft', async()=>{
  const {context}=environment();
  let resolve;
  context.api=()=>new Promise(r=>{resolve=r;});
  const pending=vm.runInContext('sendHttpToAI("traffic-1")',context);
  context.S.task='workspace-B';
  resolve({req_raw:'old request',resp_raw:'old response'});
  await pending;
  assert.equal(vm.runInContext('selectionDraftForTask()',context),null);
  assert.equal(context.S.tab,'reports');
});
