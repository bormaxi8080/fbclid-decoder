// Run the actual standalone script against a small, in-memory DOM.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const filename = process.argv[2] || 'fbclid_decoder_en.html';
const page = fs.readFileSync(filename,'utf8');
class Element {
  children = [];
  dataset = {};
  append(child){ this.children.push(child); }
  replaceChildren(){ this.children=[]; }
  get childElementCount(){ return this.children.length; }
  addEventListener(){}
  setAttribute(){}
  querySelector(){ return new Element(); }
}
const elements = new Map(Array.from(page.matchAll(/ id="([^"]+)"/g),m=>[m[1],new Element()]));
const get = key=>elements.get(key);
function altMove({row,input,item},key,options={},handled=true) {
  shortcut(row,{target:input||item,key,code:key,ctrlKey:false,altKey:true,...options},handled);
}
function shortcut(scope,options={},handled=true) {
  let prevented=false;
  scope.onkeydown({key:'z',code:'KeyZ',ctrlKey:true,metaKey:false,target:scope,
    preventDefault(){prevented=true},...options});
  assert.equal(prevented,handled);
}
get('exports').dataset.version=page.match(/id="exports" data-version="([0-9.]+)"/)[1];
assert.match(page,/<input id="redact" [^>]*>/);
assert.doesNotMatch(page.match(/<input id="redact" [^>]*>/)[0],/checked/);
get('redact').checked=false;
const document = {querySelectorAll:()=>[],getElementById:get, documentElement:{}, createElement:()=>new Element()};
const context = vm.createContext({document, URL, atob, confirm:()=>false});
const run = code=>vm.runInContext(code,context);
const inline = html=>html.match(/<script>([\s\S]*?)<\/script>/)[1];
if (page.includes('./assets/decoder.js')) {
  const js=fs.readFileSync(require('node:path').join(require('node:path').dirname(filename),'assets/decoder.js'),'utf8');
  assert.equal(js,inline(fs.readFileSync('fbclid_decoder_en.html','utf8')));
  assert.match(page,/connect-src 'none'/);
  // Persistent storage is limited to named profiles and the numeric step preference.
  const preference=js.slice(js.indexOf('const stepStorageKey='),js.indexOf('const pageSteps='));
  const manager=js.slice(js.indexOf('const profileStorageKey='),js.indexOf("$('saveProfile').onclick="));
  assert.doesNotMatch(js.replace(manager,'').replace(preference,''),/localStorage/);
  assert.doesNotMatch(js,/sessionStorage|indexedDB|fetch\(|XMLHttpRequest|sendBeacon|document\.cookie|location\./);
  run(js);
} else run(inline(page));
if(process.argv[3]==='--dfir') {
  Object.assign(context,{Blob,TextEncoder,TextDecoder,crypto:require('node:crypto').webcrypto});
  const {safe,label,collected,name,raw,edit,screen}=JSON.parse(fs.readFileSync(0,'utf8'));
  run('download=(blob,name)=>{globalThis.saved=blob;globalThis.filename=name}');
  const file=new Blob([Buffer.from(raw,'base64')]);
  file.name=name;
  get('file').files=[file];
  get('file').onchange().then(async()=>{
    get('sourceLabel').value=label;
    get('collectedAt').value=collected;
    if(edit) {
      get('url').value=edit;
      get('url').oninput();
    }
    get('language').value='ru';
    get('language').onchange();
    const btn=get('dfirSave');
    assert.ok(!btn.disabled);
    assert.match(get('dfirNote').textContent,/исходный материал/);
    await btn.onclick();
    assert.ok(!context.saved);
    if(screen) {
      get('screenMode').checked=true;
      get('screenMode').onchange();
    } else {
      get('redact').checked=safe;
      get('redact').onchange();
    }
    if(safe) assert.equal(get('sourceLabel').value,'');
    context.confirm=()=>true;
    const pending=btn.onclick();
    get('filterResult').value='warning';
    get('filterResult').onchange();
    await pending;
    assert.ok(!context.saved && btn.disabled);
    get('resetFilters').onclick();
    await btn.onclick();
    assert.ok(context.saved,get('dfirStatus').textContent);
    assert.equal(context.filename,safe?'fbclid-dfir-redacted.zip':'fbclid-dfir.zip');
    const bytes=Buffer.from(await context.saved.arrayBuffer());
    assert.ok(get('dfirStatus').textContent.endsWith(require('node:crypto').createHash('sha256').update(bytes).digest('hex')));
    process.stdout.write(bytes);
  }).catch(error=>{console.error(error);process.exitCode=1});
  return;
}
if(process.argv[3]==='--collection-roundtrip') {
  context.Blob=Blob;
  let stored=null;
  context.localStorage={getItem:()=>stored,setItem:(_,data)=>{stored=data}};
  run('refreshLocalProfiles(); download=(blob,name)=>{globalThis.saved=blob;globalThis.filename=name}');
  get('profilesFile').files=[new Blob([fs.readFileSync(0)])];
  get('profilesFile').onchange().then(async()=>{
    get('finishTransfer').onclick();
    assert.ok(stored && !get('exportProfiles').disabled);
    get('exportProfiles').onclick();
    assert.equal(context.filename,'fbclid-profiles.json');
    process.stdout.write(await context.saved.text());
  }).catch(error=>{console.error(error);process.exitCode=1});
  return;
}
if(process.argv[3]==='--profile-roundtrip') {
  context.profile=JSON.parse(fs.readFileSync(0,'utf8'));
  assert.ok(run('validProfile(profile)'));
  run('applyProfile(profile)');
  console.log(run('JSON.stringify(exportProfile())'));
  process.exit(0);
}
assert.match(get('knowledgeTitle').textContent,/Decoder knowledge base v/);
assert.match(JSON.stringify(get('knowledgeBody')),/Facebook for iPhone/);
assert.match(JSON.stringify(get('knowledgeBody')),/256002347743983 · Facebook Messenger for Android/);
get('knowledgeBody').children[2].open=true;
{
  const bytes=Buffer.concat([Buffer.from('srtc\x06app_id\x101217981644879628\x00\x01\x1e'),Buffer.alloc(44)]);
  get('url').value='https://example.org/?fbclid='+'Iw'+bytes.toString('base64url');
  get('decode').onclick();
  assert.match(JSON.stringify(get('out')),/Token platform · Iw → Facebook/);
  assert.match(JSON.stringify(get('out')),/Registered application · 1217981644879628 → Instagram Web/);
  get('language').value='ru';
  get('language').onchange();
  assert.match(JSON.stringify(get('out')),/Зарегистрированное приложение · 1217981644879628/);
  screen(true);
  assert.doesNotMatch(JSON.stringify(get('out')),/1217981644879628|Instagram Web/);
  get('clear').onclick();
  screen(false);
  get('redact').checked=false;
  get('language').value='en';
  get('language').onchange();
}
get('example').onclick();
assert.match(JSON.stringify(get('out')),/0–7/);
assert.match(JSON.stringify(get('out')),/Event timeline/);
get('collectedAt').value='2024-01-01T12:00:00Z';
get('timeZone').value='Europe/Paris';
get('timeZone').onchange();
assert.match(JSON.stringify(get('out')),/2024-01-02T21:29:36\+01:00/);
assert.match(JSON.stringify(get('out')),/Later than collection/);
get('language').value='ru';
get('language').onchange();
assert.match(get('knowledgeTitle').textContent,/База знаний декодера/);
assert.match(JSON.stringify(get('knowledgeBody')),/Чувствительные данные/);
assert.ok(get('knowledgeBody').children[2].open);
assert.match(JSON.stringify(get('out')),/Предполагаемое время клика/);
assert.match(JSON.stringify(get('out')),/Позже сбора/);
get('collectedAt').value='2024-02-31T12:00:00Z';
get('collectedAt').onchange();
assert.match(get('timeError').textContent,/время сбора/);
assert.doesNotMatch(JSON.stringify(get('out')),/Хронология событий/);
get('collectedAt').value='';
get('timeZone').value='';
get('timeZone').onchange();
assert.ok(get('timeError').hidden);
assert.match(JSON.stringify(get('out')),/Время сбора не указано/);
get('redact').checked=true;
assert.equal(JSON.parse(run('exportText()')).redacted,true);
get('redact').checked=false;
assert.equal(run('exportText()'),undefined);
get('url').value='invalid';
get('decode').onclick();
assert.equal(get('copy').disabled,true);
assert.match(JSON.stringify(get('out')),/Введите/);
get('clear').onclick();
get('redact').checked=true;
assert.equal(get('out').childElementCount,0);

const sample=run('EXAMPLE');
const batch='\uFEFFnote,url\r\n"first, ""example""","'+sample+'"\r\n"two\nlines",invalid\r\nlast,'+sample+'&fbclid=bad';
get('url').value=batch;
get('source').value='csv';
get('decode').onclick();
const report=JSON.parse(run('exportText()'));
assert.deepEqual(report.records.map(r=>r.status),['ok','error','error']);
assert.equal(report.records[2].results.length,2);
assert.ok(!JSON.stringify(report).includes(sample.split('=')[1]));
get('url').value='url\n"unterminated';
get('decode').onclick();
assert.equal(get('save').disabled,true);
get('source').value='txt';
get('url').value=sample+'\n\nbad\n'+sample;
get('decode').onclick();
assert.equal(JSON.parse(run('exportText()')).records.length,3);

for(const format of ['csv','md']) {
  get('format').value=format;
  for(const input of [sample,sample+'\nbad\n'+sample+'&fbclid=bad']) {
    get('url').value=input;
    get('decode').onclick();
    get('redact').checked=true;
    const safe=run('exportText()');
    assert.ok(safe.includes('Facebook') && !safe.includes(sample.split('=')[1]));
    assert.ok(!safe.includes('payload_hex') && !safe.includes('https'));
    assert.equal(safe.trim().split('\n').length,(input===sample?1:4)+(format==='csv'?1:2));
    get('redact').checked=false;
    context.confirm=()=>false;
    assert.equal(run('exportText()'),undefined);
    context.confirm=()=>true;
    assert.ok(run('exportText()').includes('payload_hex'));
  }
}
get('url').value='https://example.com/?fbclid=%3D1%2B2%7C%22%3Ctag%3E';
get('decode').onclick();
assert.match(run('exportText()'),/&#124;.*&#60;tag&#62;/);
get('format').value='csv';
assert.ok(run('exportText()').includes('"\'=1+2|""<tag>"'));

// Custom exports always contain CLI metadata and only the selected columns.
get('clear').onclick();
get('redact').checked=true;
get('layout').value='custom';
get('layout').onchange();
get('example').onclick();
get('format').value='json';
run("markColumns(['platform'])");
const [single]=JSON.parse(run('exportText()'));
assert.equal(single.platform,'Facebook');
assert.equal(single.row,1);
assert.equal(single.token_index,1);
assert.ok(!('field_count' in single));
get('allColumns').onclick();
get('url').value=sample+'&fbclid=bad\ninvalid';
get('decode').onclick();
const metadata=['row','token_index','status','error','version','utc','redacted','basis'];
const summary=['platform','format','structure_valid','field_count','warning_count'];
const sensitive=['url','token','fields','warnings','trailer','aem','header','epoch','payload_hex','authenticity_verified','app_ids','timestamps','diagnostic'];
assert.deepEqual([...run('selectedFields()')],summary);
get('noColumns').onclick();
assert.ok(get('save').disabled && get('copy').disabled);
assert.equal(run('exportText()'),undefined);
run("markColumns(['platform','field_count'])");
assert.ok(!get('save').disabled && !get('copy').disabled);
for(const safe of [false,true]) {
  get('redact').checked=safe;
  get('redact').onchange();
  if(!safe) run("markColumns(['platform','field_count','url','token'])");
  if(safe) {
    assert.deepEqual([...run('selectedFields()')],['platform','field_count']);
    // A stale or manually rechecked disabled input cannot bypass the allowlist.
    run("controls.get('token').input.checked=true");
  }
  const keys=[...metadata,'platform','field_count',...(safe?[]:['url','token'])];
  for(const ext of ['json','csv','md']) {
    get('format').value=ext;
    context.confirm=()=>false;
    if(!safe) assert.equal(run('exportText()'),undefined);
    context.confirm=()=>true;
    const text=run('exportText()');
    assert.equal(text.replace(/&#(\d+);/g,(_,n)=>String.fromCharCode(n)).includes(sample.split('=')[1]),!safe);
    assert.ok(!text.includes('payload_hex'));
    if(ext==='json') {
      const rows=JSON.parse(text);
      assert.deepEqual(rows.map(row=>Object.keys(row)),[keys,keys,keys]);
      assert.deepEqual(rows.map(r=>[r.row,r.token_index,r.status]),[[1,1,'ok'],[1,2,'error'],[2,1,'error']]);
      assert.equal(rows[0].field_count,3);
      assert.equal(rows[1].field_count,null);
      assert.equal(rows[2].error,'Invalid input');
      assert.equal(rows[0].redacted,safe);
    } else {
      const header=text.split(/\r?\n/)[0];
      assert.equal(header,ext==='csv'?keys.join(','):'| '+keys.join(' | ')+' |');
    }
  }
}
get('redact').checked=false;
get('redact').onchange();
get('allColumns').onclick();
assert.deepEqual([...run('selectedFields()')],[...summary,...sensitive]);
const tokenRow=run("controls.get('token')");
const tokenIndex=()=>run("selectedFields().indexOf('token')");
const stepSelect=get('choices').children[0].children[1].children[1];
assert.equal(stepSelect.value,'5');
const undoSteps=get('undoSteps'),redoSteps=get('redoSteps');
assert.ok(undoSteps.disabled && redoSteps.disabled);
function checkStepCounts(past,future) {
  assert.equal(undoSteps.textContent,run("tr('undoOrder')")+' ('+past+')');
  assert.equal(redoSteps.textContent,run("tr('redoOrder')")+' ('+future+')');
  assert.equal(get('undoStepHint').hidden,past===0);
  assert.equal(get('redoStepHint').hidden,future===0);
  assert.equal(undoSteps.disabled,past===0);
  assert.equal(redoSteps.disabled,future===0);
}
checkStepCounts(0,0);
assert.equal(stepSelect.children.length,17);
assert.equal(tokenIndex(),6);
altMove(tokenRow,'PageDown',{target:tokenRow.actions.down});
assert.equal(tokenIndex(),11);
shortcut(get('columns'));
assert.equal(tokenIndex(),6);
shortcut(get('columns'),{shiftKey:true});
assert.equal(tokenIndex(),11);
altMove(tokenRow,'PageUp');
const legacyKey='fbclid-decoder:page-step:v1';
const stepKey='fbclid-decoder:page-step:v3:export:fields';
const sharedKey='fbclid-decoder:page-step:v2:fields';
const reportStepKey='fbclid-decoder:page-step:v3:export:reportFields';
const zipStepKey='fbclid-decoder:page-step:v3:export:zipFormats';
const mergeKeys=['fields','reportFields','zipFormats'].map(list=>'fbclid-decoder:page-step:v3:merge:'+list);
const oldKeys=['tableFields','reportFields','zipFormats'].map(list=>'fbclid-decoder:page-step:v2:'+list);
const preferences=new Map();
const historyKey='fbclid-decoder:step-history:v1';
let historyData=null;
context.localStorage={
  getItem:key=>key===historyKey?historyData:preferences.get(key)??null,
  setItem(key,value){if(key===historyKey)historyData=value;else preferences.set(key,value)},
  removeItem(key){if(key===historyKey)historyData=null;else preferences.delete(key)}
};
for(const invalid of ['','0','18','1.5','03','1e1','NaN','bad']) {
  preferences.set(stepKey,invalid);
  assert.equal(run("readPageStep('fields','export')"),5);
  assert.equal(preferences.get(stepKey),invalid);
}
preferences.clear();
preferences.set(sharedKey,'4');
preferences.set(oldKeys[2],'2');
assert.equal(run("readPageStep('fields','export')"),4);
assert.equal(run("readPageStep('reportFields','export')"),4);
assert.ok(run("savePageStep('reportFields','export',5)"));
assert.equal(run("readPageStep('reportFields','export')"),5);
assert.equal(preferences.get(stepKey),'4');
assert.equal(preferences.get(zipStepKey),'2');
assert.ok(!preferences.has(sharedKey));
assert.deepEqual(mergeKeys.map(key=>preferences.get(key)),['4','4','2']);
preferences.clear();
oldKeys.forEach((key,i)=>preferences.set(key,String(i+1)));
assert.ok(run("savePageStep('fields','merge',9)"));
assert.deepEqual([stepKey,reportStepKey,zipStepKey].map(key=>preferences.get(key)),['1','2','3']);
assert.deepEqual(mergeKeys.map(key=>preferences.get(key)),['9','2','3']);
assert.ok(oldKeys.every(key=>!preferences.has(key)));
preferences.clear();
preferences.set(legacyKey,'7');
assert.equal(run("readPageStep('fields','export')"),7);
assert.equal(run("readPageStep('zipFormats','export')"),7);
stepSelect.value='3';
stepSelect.onchange();
checkStepCounts(1,0);
assert.match(undoSteps.title,/3 → 5/);
assert.ok(undoSteps.title.endsWith('Ctrl/Cmd+Z'));
undoSteps.onclick();
assert.match(redoSteps.title,/5 → 3/);
assert.ok(redoSteps.title.endsWith('Ctrl/Cmd+Shift+Z'));
checkStepCounts(0,1);
assert.equal(run('pageSteps.export.fields.value'),5);
assert.ok(undoSteps.disabled && !redoSteps.disabled);
const firstStamp=JSON.parse(historyData).times[1];
assert.ok(Number.isSafeInteger(firstStamp) && firstStamp>0);
assert.deepEqual(JSON.parse(historyData),{current:Array(6).fill(5),past:[],future:[[3,5,5,5,5,5]],times:[null,firstStamp]});
assert.equal(run('loadStepHistory().future.length'),1);
redoSteps.onclick();
checkStepCounts(1,0);
assert.equal(run('pageSteps.export.fields.value'),3);
altMove(tokenRow,'PageDown');
assert.equal(tokenIndex(),9);
assert.equal(preferences.has(legacyKey),false);
assert.equal(preferences.get(zipStepKey),'7');
assert.equal(preferences.get(reportStepKey),'7');
assert.ok(run("savePageStep('reportFields','export',5)"));
assert.equal(preferences.get(stepKey),'3');
assert.equal(run("readPageStep('zipFormats','export')"),7);
assert.ok(run("savePageStep('zipFormats','export',5)"));
assert.equal(run("readPageStep('fields','export')"),3);
stepSelect.value='17';
stepSelect.onchange();
shortcut(get('columns'));
assert.equal(tokenIndex(),6);
shortcut(get('columns'),{shiftKey:true});
assert.equal(tokenIndex(),9);
altMove(tokenRow,'PageUp');
assert.equal(tokenIndex(),0);
shortcut(get('columns'));
shortcut(get('columns'));
stepSelect.value='5';
stepSelect.onchange();
assert.deepEqual(mergeKeys.map(key=>preferences.get(key)),['7','7','7']);
for(const list of ['fields','reportFields','zipFormats'])
  assert.ok(run("savePageStep('"+list+"','merge',5)"));
assert.equal(preferences.size,0);
const panelRows=['exportStepLists','mergeStepLists'].flatMap(id=>get(id).children);
const panelSteps=panelRows.map(row=>row.children[1].children[0]);
const individualResets=panelRows.map(row=>row.children[1].children[1]);
assert.ok(individualResets.every(button=>button.disabled));
assert.equal(panelSteps.length,6);
panelSteps.forEach((select,i)=>{
  select.value=String(6+i);
  select.onchange();
});
assert.equal(preferences.size,6);
const keysByRow=[stepKey,reportStepKey,zipStepKey,...mergeKeys];
individualResets.forEach((button,i)=>{
  assert.ok(!button.disabled);
  button.onclick();
  assert.ok(button.disabled);
  assert.deepEqual(keysByRow.map(key=>preferences.get(key)),keysByRow.map((_,j)=>i===j?undefined:String(j+6)));
  panelSteps[i].value=String(i+6);
  panelSteps[i].onchange();
});
const beforeReset=keysByRow.map(key=>preferences.get(key));
get('resetSteps').onclick();
const changesInHint=action=>get(action+'StepHint').textContent.match(/\d+ → \d+/g);
assert.deepEqual(changesInHint('undo'),beforeReset.map(n=>'5 → '+n));
assert.equal(preferences.size,0);
undoSteps.onclick();
assert.deepEqual(changesInHint('redo'),beforeReset.map(n=>n+' → 5'));
assert.deepEqual(keysByRow.map(key=>preferences.get(key)),beforeReset);
redoSteps.onclick();
assert.equal(preferences.size,0);
undoSteps.onclick();
const resetExport=get('resetExportSteps'), resetMerge=get('resetMergeSteps');
assert.ok(!resetExport.disabled && !resetMerge.disabled);
resetExport.onclick();
assert.deepEqual(changesInHint('undo'),beforeReset.slice(0,3).map(n=>'5 → '+n));
assert.deepEqual([...preferences],mergeKeys.map((key,i)=>[key,String(9+i)]));
assert.ok(resetExport.disabled && !resetMerge.disabled && !get('resetSteps').disabled);
assert.ok(redoSteps.disabled);
shortcut(get('stepSettings'));
assert.deepEqual(keysByRow.map(key=>preferences.get(key)),beforeReset);
shortcut(get('stepSettings'),{shiftKey:true});
assert.equal(preferences.size,3);
panelSteps[0].value='4';
panelSteps[0].onchange();
resetMerge.onclick();
assert.deepEqual([...preferences],[[stepKey,'4']]);
assert.ok(!resetExport.disabled && resetMerge.disabled);
preferences.clear();
preferences.set(legacyKey,'7');
resetExport.onclick();
assert.deepEqual(mergeKeys.map(key=>preferences.get(key)),['7','7','7']);
assert.deepEqual([...run("Object.keys(stepKeys).map(group=>readPageStep(group,'export'))")],[5,5,5]);
preferences.set(legacyKey,'4');
preferences.set(sharedKey,'2');
preferences.set('unrelated','keep');
get('resetSteps').onclick();
assert.deepEqual([...preferences],[['unrelated','keep']]);
preferences.clear();
assert.ok(get('resetSteps').disabled);
assert.deepEqual([...run("Object.values(pageSteps).flatMap(group=>Object.values(group).map(p=>p.value))")],Array(6).fill(5));
const cleanSnapshot=Array(6).fill(5);
for(const malformed of ['{',null,'x'.repeat(5000),...[
  {current:cleanSnapshot,past:[[1,2]],future:[]},
  {current:cleanSnapshot,past:[],future:[[0,1,2,3,4,5]]},
  {current:cleanSnapshot,past:[['1',2,3,4,5,6]],future:[]},
  {current:Array(6).fill(3),past:[cleanSnapshot],future:[]}
].map(value=>JSON.stringify(value))]){
  historyData=malformed;
  assert.equal(run('JSON.stringify(loadStepHistory())'),'{"past":[],"future":[]}');
}
historyData=JSON.stringify({current:cleanSnapshot,past:[Array(6).fill(4)],future:[]});
assert.deepEqual([...run('loadStepHistory().times')],[null,null]);
historyData=JSON.stringify({...JSON.parse(historyData),times:[firstStamp,'bad']});
assert.deepEqual([...run('loadStepHistory().times')],[firstStamp,null]);
run('globalThis.savedNow=Date.now; Date.now=()=>1700000000000');
for(let i=0;i<110;i++){
  run('Date.now=()=>'+(1700000000000+i*1000));
  stepSelect.value=String(1+i%2);
  stepSelect.onchange();
}
run('Date.now=savedNow');
const retainedTimes=Array.from({length:101},(_,i)=>1700000000000+(i+9)*1000);
assert.deepEqual(JSON.parse(historyData).times,retainedTimes);
checkStepCounts(100,0);
assert.equal(JSON.parse(historyData).past.length,100);
assert.equal(run('loadStepHistory().past.length'),100);
const timeline=get('stepTimeline'), states=get('stepStates');
timeline.open=true;
timeline.ontoggle();
assert.equal(states.children.length,101);
const snapshots=run('JSON.stringify(stepStatesInOrder())');
function jump(index) {
  states.children[index].children[0].children.find(node=>node.onclick).onclick();
  checkStepCounts(index,100-index);
  assert.equal(run('JSON.stringify(stepStatesInOrder())'),snapshots);
  assert.deepEqual(JSON.parse(historyData).times,retainedTimes);
  assert.deepEqual(JSON.parse(historyData).current,JSON.parse(snapshots)[index]);
  assert.equal(get('stepPosition').textContent,'('+(index+1)+' / 101)');
}
jump(0);
jump(47);
jump(100);
const storage=context.localStorage;
const clearHistory=get('clearStepHistory');
undoSteps.onclick();
assert.ok(!undoSteps.disabled && !redoSteps.disabled && !clearHistory.disabled);
checkStepCounts(99,1);
const keepValues=run('JSON.stringify(currentSteps())'), keepData=historyData;
const keepPreferences=[...preferences];
const oldConfirm=context.confirm;
context.confirm=()=>false;
clearHistory.onclick();
assert.equal(historyData,keepData);
assert.ok(!undoSteps.disabled && !redoSteps.disabled);
context.confirm=()=>true;
context.localStorage={...storage,removeItem(){throw Error()}};
clearHistory.onclick();
checkStepCounts(0,0);
assert.equal(states.children.length,1);
assert.deepEqual([...run('stepStacks.times')],[null]);
timeline.open=false;
timeline.ontoggle();
assert.ok(undoSteps.disabled && redoSteps.disabled && !clearHistory.disabled);
assert.equal(get('stepStatus').textContent,run("tr('historyClearFailed')"));
context.localStorage=storage;
clearHistory.onclick();
assert.equal(historyData,null);
assert.ok(clearHistory.disabled);
assert.equal(run('JSON.stringify(currentSteps())'),keepValues);
assert.deepEqual([...preferences],keepPreferences);
context.confirm=oldConfirm;
context.localStorage={...storage,setItem(k,v){if(k===historyKey)throw Error();storage.setItem(k,v)}};
stepSelect.value='5';
stepSelect.onchange();
assert.equal(get('stepStatus').textContent,run("tr('historyUnsaved')"));
context.localStorage={getItem(){throw Error()},setItem(){throw Error()}};
assert.equal(run("readPageStep('fields','export')"),5);
stepSelect.value='2';
stepSelect.onchange();
assert.equal(run('pageSteps.export.fields.value'),2);
assert.equal(run('pageSteps.export.fields.saved'),false);
assert.equal(run('pageSteps.export.zipFormats.saved'),true);
assert.equal(run('pageSteps.export.zipFormats.value'),5);
individualResets[0].onclick();
assert.ok(!individualResets[0].disabled);
undoSteps.onclick();
assert.equal(run('pageSteps.export.fields.value'),2);
redoSteps.onclick();
assert.equal(run('pageSteps.export.fields.value'),5);
assert.ok(individualResets.slice(1).every(button=>button.disabled));
resetExport.onclick();
assert.ok(!resetExport.disabled && resetMerge.disabled);
assert.equal(get('stepStatus').textContent,run("tr('stepsUnsaved')"));
get('resetSteps').onclick();
assert.equal(run('pageSteps.export.fields.value'),5);
assert.equal(get('stepStatus').textContent,run("tr('stepsUnsaved')"));
assert.ok(!get('resetSteps').disabled);
context.localStorage={removeItem:key=>preferences.delete(key)};
get('resetSteps').onclick();
assert.ok(get('resetSteps').disabled);
delete context.localStorage;
stepSelect.value='5';
stepSelect.onchange();
assert.deepEqual([...run('selectedFields()')],[...summary,...sensitive]);
get('redact').checked=true;
get('clear').onclick();
assert.equal(get('layout').value,'standard');
assert.ok(get('redact').checked && get('columns').hidden);

// Optional output for comparing the actual web reports with Python analysis().
if(process.argv.includes('--parity')) {
  get('format').value='json';
  get('layout').value='custom';
  get('url').value=sample+'&fbclid=bad\ninvalid\n'+sample+'!';
  get('decode').onclick();
  context.confirm=()=>true;
  const reports=[true,false].map(safe=>{
    get('redact').checked=safe;
    get('redact').onchange();
    get('allColumns').onclick();
    return JSON.parse(run('exportText()'));
  });
  process.stdout.write(JSON.stringify(reports));
}

// Context extraction never renders supplied markup or exports hidden parents.
{
  const prev=context.confirm,save=run('download');
  get('clear').onclick();
  get('language').value='en';
  const nested='https://example.net/?fbclid=bad&utm_source=secret';
  const wrapped=sample+'&amp;url='+encodeURIComponent(nested)+'&amp;utm_source=outer';
  get('contextMode').checked=true;
  get('contextMode').onchange();
  get('url').value='<a href="'+wrapped+'">example</a>';
  get('decode').onclick();
  const panel=get('urlContext');
  panel.open=true;
  panel.ontoggle();
  const body=()=>JSON.stringify(get('contextBody'));
  assert.match(get('contextTitle').textContent,/Nested: 1/);
  assert.match(body(),/utm_source = secret/);
  assert.match(body(),/Parent #1/);
  get('language').value='ru';
  get('language').onchange();
  assert.match(body(),/Родительская ссылка #1/);
  get('filterPlatform').value='Facebook';
  get('filterPlatform').onchange();
  assert.doesNotMatch(body(),/secret|outer/);
  assert.doesNotMatch(run('JSON.stringify(current)'),/secret|outer/);
  assert.match(body(),/скрыты из-за фильтров/);
  get('resetFilters').onclick();
  context.Blob=class {constructor(parts){this.data=JSON.parse(parts[0])}};
  run('download=blob=>globalThis.urlData=blob.data');
  get('redact').checked=false;
  context.confirm=()=>false;
  get('contextSave').onclick();
  assert.equal(context.urlData,undefined);
  context.confirm=()=>true;
  get('contextSave').onclick();
  assert.equal(context.urlData.links[0].original,wrapped);
  screen(true);
  assert.doesNotMatch(body(),/https|secret|outer/);
  get('contextSave').onclick();
  assert.ok(context.urlData.redacted && !context.urlData.links);
  get('clear').onclick();
  screen(false);
  assert.ok(panel.hidden && !get('contextMode').checked);
  get('url').value='https://example.org/?utm_source=standalone';
  get('contextMode').checked=true;
  get('decode').onclick();
  assert.ok(!panel.hidden && get('save').disabled);
  assert.match(body(),/standalone/);
  get('clear').onclick();
  panel.open=false;
  context.confirm=prev;
  context.download=save;
  delete context.Blob;
}
// Automatic priorities are separate from legacy warning filters and exports.
{
  const prev=context.confirm,save=run('download');
  get('clear').onclick();
  get('language').value='en';
  get('redact').checked=false;
  get('url').value='invalid';
  get('decode').onclick();
  assert.match(get('anomalyTitle').textContent,/High: 1/);
  assert.ok(get('save').disabled);
  get('url').value=sample+'&fbclid=bad';
  get('decode').onclick();
  const panel=get('anomalies');
  panel.open=true;
  panel.ontoggle();
  const body=()=>JSON.stringify(get('anomalyResults'));
  assert.match(get('anomalyTitle').textContent,/High: 1/);
  assert.match(body(),/Token 2 · Unrecognized token prefix/);
  get('collectedAt').value='2024-01-01T12:00:00Z';
  get('collectedAt').onchange();
  assert.match(body(),/after_collection/);
  assert.ok(body().indexOf('unknown_header')<body().indexOf('after_collection'));
  get('language').value='ru';
  get('language').onchange();
  assert.match(get('anomalyTitle').textContent,/Высокий: 1/);
  assert.match(body(),/Позже сбора/);
  get('filterResult').value='error';
  get('filterResult').onchange();
  assert.doesNotMatch(body(),/after_collection/);
  context.Blob=class {constructor(parts){this.data=JSON.parse(parts[0])}};
  run('download=blob=>globalThis.anomalyDownload=blob.data');
  context.confirm=()=>false;
  get('anomalySave').onclick();
  assert.equal(context.anomalyDownload,undefined);
  context.confirm=()=>true;
  get('anomalySave').onclick();
  assert.equal(context.anomalyDownload.findings[0].token_index,2);
  get('redact').checked=true;
  get('redact').onchange();
  get('anomalySave').onclick();
  assert.equal(context.anomalyDownload.counts.high,1);
  assert.ok(context.anomalyDownload.redacted && !context.anomalyDownload.findings);
  get('collectedAt').value='invalid';
  get('collectedAt').onchange();
  assert.ok(get('anomalySave').disabled);
  assert.equal(get('anomalyResults').childElementCount,0);
  screen(true);
  assert.doesNotMatch(body(),/unknown_header|2024-|Токен 2/);
  get('clear').onclick();
  screen(false);
  assert.ok(panel.hidden);
  panel.open=false;
  context.confirm=prev;
  context.download=save;
  delete context.Blob;
}
// Filtered link correlations, full download consent and screen privacy.
{
  const prev=context.confirm,save=run('download');
  get('clear').onclick();
  get('language').value='en';
  get('redact').checked=false;
  const line=sample+'&other=private-correlation';
  get('url').value=line+'\n'+line;
  get('decode').onclick();
  const panel=get('correlations');
  panel.open=true;
  panel.ontoggle();
  const body=()=>JSON.stringify(get('correlationResults'));
  assert.match(body(),/Exact URL duplicates: 1/);
  assert.match(body(),/Overlapping pairs: 1/);
  assert.match(body(),/private-correlation/);
  get('language').value='ru';
  get('language').onchange();
  assert.match(body(),/Точные дубликаты токенов: 1/);
  get('filterPlatform').value='Instagram';
  get('filterPlatform').onchange();
  assert.ok(panel.hidden);
  assert.doesNotMatch(body(),/private-correlation/);
  get('resetFilters').onclick();
  context.Blob=class {constructor(parts){this.data=JSON.parse(parts[0])}};
  run('download=blob=>globalThis.linksReport=blob.data');
  context.confirm=()=>false;
  get('correlationSave').onclick();
  assert.equal(context.linksReport,undefined);
  context.confirm=()=>true;
  get('correlationSave').onclick();
  assert.equal(context.linksReport.overlaps[0].right,'2/1');
  get('redact').checked=true;
  get('redact').onchange();
  get('correlationSave').onclick();
  assert.ok(context.linksReport.redacted && !context.linksReport.groups && !context.linksReport.overlaps);
  screen(true);
  assert.doesNotMatch(body(),/private-correlation|2024-|1\/1|fbclid=/);
  assert.match(body(),/Пересекающихся пар: 1/);
  get('clear').onclick();
  screen(false);
  assert.ok(panel.hidden);
  panel.open=false;
  context.confirm=prev;
  context.download=save;
  delete context.Blob;
}
// Independent experimental download follows filters and the two privacy controls.
{
  const prev=context.confirm,save=run('download');
  const unknown=(header,tail)=>header+Buffer.from('zzzzababababab'+tail+'1234').toString('base64url');
  get('clear').onclick();
  get('language').value='en';
  get('redact').checked=false;
  get('url').value='https://example.org/?fbclid='+unknown('Iw','X')+'&fbclid='+unknown('PA','Y');
  get('decode').onclick();
  const panel=get('unknownResearch');
  panel.open=true;
  panel.ontoggle();
  const body=()=>JSON.stringify(get('unknownResults'));
  assert.match(body(),/First difference: \+14/);
  assert.match(body(),/6162 × 5/);
  get('language').value='ru';
  get('language').onchange();
  assert.match(body(),/Первое отличие/);
  get('filterPlatform').value='Instagram';
  get('filterPlatform').onchange();
  assert.match(body(),/1\/2 @0/);
  assert.doesNotMatch(body(),/1\/1 @0/);
  context.Blob=class {constructor(parts){this.data=JSON.parse(parts[0])}};
  run('download=blob=>globalThis.unknownData=blob.data');
  context.confirm=()=>false;
  get('unknownSave').onclick();
  assert.equal(context.unknownData,undefined);
  context.confirm=()=>true;
  get('unknownSave').onclick();
  assert.equal(context.unknownData.groups[0].variants[0].locations[0].token_index,2);
  get('redact').checked=true;
  get('redact').onchange();
  get('unknownSave').onclick();
  assert.ok(context.unknownData.redacted && !context.unknownData.groups);
  screen(true);
  assert.doesNotMatch(body(),/7a7a7a7a|6162|@0/);
  screen(false);
  get('clear').onclick();
  assert.ok(panel.hidden);
  assert.equal(get('unknownResults').childElementCount,0);
  panel.open=false;
  context.confirm=prev;
  context.download=save;
  delete context.Blob;
}
// Diagnostics are localized in the full view and absent from the protected DOM.
get('clear').onclick();
get('language').value='en';
get('url').value='https://example.org/?fbclid=IwAQI';
get('decode').onclick();
assert.match(JSON.stringify(get('out')), /Interpretation confidence/);
assert.match(JSON.stringify(get('out')), /Only the prefix/);
assert.match(JSON.stringify(get('out')), /Unrecognized trailer version .unknown_version/);
get('language').value='ru';
get('language').onchange();
assert.match(JSON.stringify(get('out')), /Достоверность интерпретации/);
assert.match(JSON.stringify(get('out')), /только на префиксе/);
assert.match(JSON.stringify(get('out')), /Неизвестная версия завершающего блока .unknown_version/);
screen(true);
assert.doesNotMatch(JSON.stringify(get('out')), /unknown_version|IwAQI|Достоверность интерпретации|только на префиксе/);
screen(false);

// Screen privacy must remove the original input and rendered details, not just style them.
get('clear').onclick();
get('language').value='en';
get('format').value='json';
get('url').value=sample+'&private=private-marker';
get('decode').onclick();
assert.ok(JSON.stringify(get('out')).includes('private-marker'));
get('redact').checked=false;
get('redact').onchange();
function screen(active) {
  get('screenMode').checked=active;
  get('screenMode').onchange();
}
function checkPrivate(node) {
  const content=JSON.stringify(node);
  for(const secret of ['private-marker',sample.split('=')[1],'2024-01-02T20:29:36Z',
      'payload_hex','636c636b00015180','app_id','_aem_','fbclid=','Full local JSON'])
    assert.ok(!content.includes(secret));
  assert.equal(get('url').value,'');
}
get('collectedAt').value='2024-01-01T12:00:00Z';
get('timeZone').value='Europe/Paris';
get('timeZone').onchange();
screen(true);
assert.ok(get('timeSettings').hidden);
assert.equal(get('collectedAt').value,'');
assert.equal(get('timeZone').value,'');
assert.doesNotMatch(JSON.stringify(get('out')),/Europe\/Paris|Event timeline|2024-01-01T12:00:00Z/);
checkPrivate(get('out'));
assert.ok(get('redact').disabled && get('redact').checked);
assert.match(JSON.stringify(get('out')),/Field count: 3/);
get('redact').checked=false; // UI state alone cannot turn off safe export.
assert.equal(JSON.parse(run('exportText()')).redacted,true);
get('language').value='ru';
get('language').onchange();
checkPrivate(get('out'));
assert.match(JSON.stringify(get('out')),/Число полей: 3/);
context.confirm=()=>false;
screen(false);
assert.ok(get('screenMode').checked);
checkPrivate(get('out'));
context.confirm=()=>true;
screen(false);
assert.equal(get('url').value,sample+'&private=private-marker');
assert.ok(JSON.stringify(get('out')).includes('private-marker'));
assert.ok(!get('redact').disabled && get('redact').checked);

screen(true);
let prevented=false;
get('url').onpaste({preventDefault(){prevented=true},clipboardData:{getData:()=>batch}});
assert.ok(prevented);
get('source').value='csv';
get('decode').onclick();
for(const panel of get('out').children.slice(1)) {
  panel.open=true;
  panel.ontoggle();
  checkPrivate(panel);
}
assert.match(JSON.stringify(get('out')),/Ошибка входных данных/);
get('clear').onclick();
assert.ok(get('screenMode').checked);
assert.equal(run('readInput()'),'');
assert.equal(run('exportText()'),undefined);
screen(false);
assert.equal(get('url').value,'');

// Check every text string passed to the renderer, including error rows.
// The browser suite also compares real PNG bytes for different private inputs.
const labels=[];
const drawing=new Proxy({fillText(value){labels.push(value)},measureText(value){return {width:value.length*12}}},{
  get(target,key){return target[key] || (()=>{});}
});
context.Path2D=class {};
context.canvas={getContext:()=>drawing};
get('language').value='ru';
get('url').value=sample+'&secret=private-marker\ninvalid\n'+sample+'!';
get('decode').onclick();
assert.equal(get('png').disabled,false);
get('redact').checked=true;
get('redact').onchange();
run("drawSummary(canvas,pngSummary(current,0),true,$('exports').dataset.version)");
assert.ok(labels.includes('ОБЕЗЛИЧЕНО') && labels.includes('Ошибка'));
assert.ok(labels.includes('Facebook') && labels.includes('Предупр.'));
assert.doesNotMatch(labels.join(' '),/private-marker|invalid|https:|IwY2x|AEM|app_id|2024-|payload_hex/);
const preview=get('previewCanvas');
preview.getContext=()=>drawing;
const expected=labels.splice(0);
get('previewToggle').onclick();
assert.deepEqual(labels.splice(0),expected);
assert.match(get('previewStatus').textContent,/Страница 1 \/ 1/);
get('noReport').onclick();
assert.equal(preview.width,0);
assert.match(get('previewStatus').textContent,/Выберите хотя бы одно поле/);
run("reportControls.get('format').input.checked=true; changeReportFields()");
assert.ok(labels.includes('Современный') && !labels.includes('Facebook'));
get('allReport').onclick();
const privateRows=JSON.stringify(run('pngSummary(current,0)'));
get('redact').checked=true;
assert.equal(JSON.stringify(run('pngSummary(current,0)')),privateRows);
get('url').value=Array(21).fill(sample).join('\n');
get('decode').onclick();
assert.equal(run('pngSummary(current,0).rows.length'),20);
assert.equal(run('pngSummary(current,1).rows[0].index'),'21 / 1');
assert.equal(get('pngPage').hidden,false);
assert.equal(preview.height,2024);
assert.equal(get('pagePicker').hidden,false);
const ranges=get('pageRanges');
function enterRanges(value) {
  ranges.value=value;
  ranges.oninput();
}
assert.equal(ranges.value,'1–2');
assert.deepEqual(Array.from(run("parsePageRanges('1–3, 5, 7–10',10).pages")),[0,1,2,4,6,7,8,9]);
assert.deepEqual(Array.from(run("parsePageRanges('10, 7—9, 5, 1 - 3, 2−3, 7',10).pages")),[0,1,2,4,6,7,8,9]);
assert.equal(run("formatPageRanges([0,1,2,4,6,7,8,9])"),'1–3, 5, 7–10');
for(const invalid of ['0','3','1–3','2–1','1-','1,,2','1.5','1,secret','1-999999999999999999999']) {
  enterRanges(invalid);
  assert.ok(get('pdf').disabled && get('zip').disabled && !get('png').disabled);
  assert.match(get('rangeError').textContent,/[А-Яа-я]/);
  assert.equal(run('exportPages.length'),0);
}
get('allReport').onclick();
assert.ok(get('pdf').disabled);
get('allPages').onclick();
assert.equal(get('rangeError').textContent,'');
assert.equal(ranges.value,'1–2');
enterRanges(' 2, 2 ');
ranges.onblur();
assert.equal(ranges.value,'2');
assert.deepEqual(Array.from(run('exportPages')),[1]);
enterRanges('');
assert.ok(get('pdf').disabled && get('zip').disabled);
get('noPages').onclick();
assert.ok(get('pdf').disabled && get('zip').disabled && !get('png').disabled);
assert.match(get('pageCount').textContent,/Выберите хотя бы одну страницу/);
get('pngPage').value='1';
labels.length=0;
get('pngPage').onchange();
assert.equal(preview.height,580);
get('currentPage').onclick();
assert.deepEqual(Array.from(run('exportPages')),[1]);
assert.ok(labels.includes('21 / 1') && !labels.includes('1 / 1'));
get('language').value='en';
get('language').onchange();
assert.match(get('previewStatus').textContent,/Page 2 \/ 2/);
get('previewToggle').onclick();
assert.ok(get('preview').hidden && !preview.width);
assert.equal(get('pdf').textContent,'Download PDF (1 / 2)');
assert.deepEqual(Array.from(run('exportPages')),[1]);
get('previewToggle').onclick();
get('url').oninput();
assert.ok(get('preview').hidden && !preview.width && get('previewToggle').disabled);
get('language').value='ru';
get('clear').onclick();
assert.ok(get('png').disabled && get('pngPage').hidden);

// Exercise every nonempty subset on single cards and batch pages.
const reportInputs=Array.from(run('reportControls.values()'),c=>c.input);
assert.deepEqual(reportInputs.map(input=>input.value),
  ['platform','format','structure_valid','field_count','warning_count']);
get('noReport').onclick();
assert.ok(get('png').disabled && get('zip').disabled && get('pdf').disabled);
get('example').onclick();
assert.ok(get('png').disabled && !get('save').disabled);
const batchLabels=[['Platform','Format','Recognized','Fields','Warnings'],
  ['Платформа','Формат','Распознано','Поля','Предупр.']];
for(const ru of [false,true]) {
  get('language').value=ru?'ru':'en';
  get('language').onchange();
  for(const batch of [false,true]) {
    get('url').value=batch?sample+'\ninvalid':sample;
    get('decode').onclick();
    const names=batch?batchLabels[+ru]:run('Object.values(summaryFields).map(v=>v['+(+ru)+'])');
    labels.length=0;
    run("reportKeys=Object.keys(summaryFields).reverse();drawSummary(canvas,pngSummary(current,0),"+ru+",'test')");
    assert.deepEqual(labels.filter(label=>names.includes(label)),[...names].reverse());
    for(let mask=1;mask<32;mask++) {
      reportInputs.forEach((input,i)=>input.checked=!!(mask & (1<<i)));
      reportInputs[0].onchange();
      labels.length=0;
      run("drawSummary(canvas,pngSummary(current,0),"+ru+",'test')");
      // The full card uses platform and format as its heading.
      if(batch || mask!==31)
        names.forEach((name,i)=>assert.equal(labels.includes(name),reportInputs[i].checked,name));

      assert.equal(labels.includes('Facebook'),reportInputs[0].checked);
      assert.equal(labels.some(value=>/^(Современный|Modern)/.test(value)),reportInputs[1].checked);
      if(batch) assert.match(labels.join(' '),/Ошибка|Error/);
    }
  }
}
get('clear').onclick();
assert.ok(reportInputs.every(input=>input.checked));

// Filters match individual results, including mixed URLs and partial tokens.
const igLegacy='https://example.com/?fbclid=PA'+Buffer.from([1,166,...Array(42).fill(0)]).toString('base64url');
const igPartial='https://example.com/?fbclid=PAAQ';
get('url').value=['invalid',sample+'!',sample+'&fbclid=bad',igLegacy,igPartial].join('\n');
get('format').value='json';
get('decode').onclick();
function filter(result='',platform='',format='') {
  get('filterResult').value=result;
  get('filterPlatform').value=platform;
  get('filterFormat').value=format;
  get('filterResult').onchange();
  return Array.from(run('current?pngSummary(current,0).rows:[]'),r=>r.index);
}
assert.deepEqual(filter('error'),['1 / 1','3 / 2']);
assert.deepEqual(filter('warning'),['2 / 1','5 / 1']);
assert.deepEqual(filter('recognized'),['2 / 1','3 / 1','4 / 1']);
assert.deepEqual(filter('clean'),['3 / 1','4 / 1']);
assert.deepEqual(filter('','Instagram'),['4 / 1','5 / 1']);
assert.deepEqual(filter('warning','Instagram','unknown/partial'),['5 / 1']);
assert.deepEqual(filter('recognized','Instagram','legacy'),['4 / 1']);
assert.deepEqual(filter('clean','Instagram','modern'),[]);
for(const id of ['pdf','zip','png','save','copy','previewToggle']) assert.ok(get(id).disabled);
assert.equal(run('exportText()'),undefined);
assert.deepEqual(filter('clean','Facebook','modern'),['3 / 1']);
const filtered=JSON.parse(run('exportText()'));
assert.equal(filtered.records.length,1);
assert.equal(filtered.records[0].row,3);
assert.equal(filtered.records[0].status,'ok');
assert.doesNotMatch(JSON.stringify(filtered),/https|invalid|payload_hex|IwY2/);
get('redact').checked=false;
context.confirm=()=>true;
assert.doesNotMatch(run('exportText()'),/fbclid=bad/);
get('redact').checked=true;
filter('error');
for(const ext of ['csv','md']) {
  get('format').value=ext;
  const text=run('exportText()');
  assert.doesNotMatch(text,/Facebook|Instagram|https|fbclid/);
  assert.equal(text.trim().split('\n').length,ext==='csv'?3:4);
}
get('format').value='json';
get('layout').value='custom';
get('layout').onchange();
assert.deepEqual(JSON.parse(run('exportText()')).map(x=>[x.row,x.token_index]),[[1,1],[3,2]]);
get('resetFilters').onclick();
assert.equal(JSON.parse(run('exportText()')).length,6);
get('clear').onclick();
get('url').value=Array.from({length:162},(_,i)=>i%2?sample:'invalid').join('\n');
get('decode').onclick();
filter('recognized');
assert.equal(ranges.value,'1–5');
get('evenPages').onclick();
assert.equal(ranges.value,'2, 4');
assert.deepEqual(Array.from(run('exportPages')),[1,3]);
get('oddPages').onclick();
assert.equal(ranges.value,'1, 3, 5');
get('language').value='en';
get('language').onchange();
assert.equal(ranges.value,'1, 3, 5');
assert.equal(run("pngSummary(current,4).rows[0].index"),'162 / 1');
filter('error');
assert.equal(ranges.value,'1–5');
get('clear').onclick();
assert.equal(get('filterResult').value,'');

// Exercise the embedded ZIP writer independently of a browser download.
context.Blob=Blob;
context.TextEncoder=TextEncoder;
async function checkArchive() {
  assert.ok(get('pdf').disabled);
  // Reconstruct the text via the PDF's own Unicode map, including the
  // wordmark path. No private input may appear with redaction on.
  get('url').value=Array(40).fill(sample+'&secret=private-marker').concat('invalid').join('\n');
  get('decode').onclick();
  get('redact').checked=true;
  get('redact').onchange();
  context.canvas.toBlob=fn=>fn(new Blob([Uint8Array.of(255,0,1)],{type:'image/jpeg'}));
  assert.deepEqual(Array.from(run('exportPages')),[0,1,2]);
  const middle=run('pageInputs[1].input');
  middle.checked=false;
  middle.onchange();
  assert.equal(ranges.value,'1, 3');
  enterRanges('3, 1-1, 3');
  assert.deepEqual(Array.from(run('exportPages')),[0,2]);
  const create=document.createElement;
  document.createElement=()=>context.canvas;
  const originalDownload=run('download');
  run('download=blob=>globalThis.saved=blob');
  let pdf;
  for(const ru of [false,true]) for(const custom of [false,true]) {
    document.createElement=create;
    get('language').value=ru?'ru':'en';
    get('language').onchange();
    document.createElement=()=>context.canvas;
    reportInputs[0].checked=!custom;
    reportInputs[0].onchange();
    labels.length=0;
    context.saved=null;
    await get('pdf').onclick();
    pdf=context.saved;
    assert.ok(labels.includes('41 / 1') && !labels.includes('21 / 1'));
    const source=Buffer.from(await pdf.arrayBuffer()).toString('latin1');
    const chars=new Map(Array.from(source.matchAll(/<([a-f0-9]{2})> <([a-f0-9]{4})>/g),
      m=>[m[1],String.fromCharCode(parseInt(m[2],16))]));
    const strings=Array.from(source.matchAll(/Tm <([a-f0-9]+)> Tj/g),
      m=>m[1].match(/../g).map(code=>chars.get(code)).join(''));
    assert.deepEqual(strings.filter(x=>x!=='OSINTech'),labels);
    assert.equal(strings.filter(x=>x==='OSINTech').length,2);
    assert.ok(strings.includes(ru?'Современный':'Modern') && strings.includes(ru?'Ошибка':'Error'));
    assert.equal(strings.includes('Facebook'),!custom);
    assert.equal(strings.includes(ru?'Платформа':'Platform'),!custom);
    assert.doesNotMatch(strings.join(' '),/private-marker|invalid|https:|IwY2x|AEM|app_id|payload_hex/);
  }
  get('noZip').onclick();
  assert.ok(get('zip').disabled && !get('pdf').disabled);
  assert.match(get('zipTypes').textContent,/Выберите/);
  for(const ext of ['md','csv','json']) {
    const input=run("zipControls.get('"+ext+"').input");
    input.checked=true;
    input.onchange();
  }
  run("zipControls.get('csv').actions.up.onclick()");
  await get('zip').onclick();
  require('node:child_process').execFileSync('python3',['-c',`
import csv, io, json, sys, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as data:
    assert data.testzip() is None
    assert data.namelist() == ['fbclid-redacted.'+ext for ext in ('csv','json','md')]
    table, raw, md = [data.read(name).decode('utf-8-sig') for name in data.namelist()]
    for text in (raw, table, md):
        assert not any(key in text for key in ('private-marker','https:', 'IwY2x','platform','payload_hex','utc'))
    rows = json.loads(raw)
    expected = list(range(1,21))+[41]
    assert [r['row'] for r in rows] == expected and all(r['redacted'] for r in rows)
    assert rows[-1]['error'] == 'Invalid input'
    assert [int(r['row']) for r in csv.DictReader(io.StringIO(table))] == expected
    assert [int(line.split('|')[1]) for line in md.splitlines()[2:]] == expected
`],{input:Buffer.from(await context.saved.arrayBuffer())});
  run("zipControls.get('csv').actions.down.onclick()");
  get('allZip').onclick();
  const cancelled=get('zip').onclick();
  get('noZip').onclick();
  context.saved=null;
  await cancelled;
  assert.equal(context.saved,null);
  run("setZipTypes(['png'])");
  const exporting=get('zip').onclick();
  enterRanges('1–3');
  context.saved=null;
  await exporting;
  assert.equal(context.saved,null);
  assert.ok(!get('pdf').disabled && !get('pageStatus').textContent);
  document.createElement=create;
  context.download=originalDownload;
  get('clear').onclick();
  assert.equal(pdf.type,'application/pdf');
  const raw=Buffer.from(await pdf.arrayBuffer()).toString('latin1');
  assert.ok(raw.startsWith('%PDF-1.4'));
  assert.match(raw,/\/Lang \(ru-RU\)/);
  assert.ok(raw.includes('/Kids [3 0 R 6 0 R]'));
  const xref=Number(raw.match(/startxref\n(\d+)\n%%EOF/)[1]);
  const lines=raw.slice(xref).split('\n');
  const count=Number(lines[1].split(' ')[1]);
  assert.ok(count>10 && raw.includes('/Size '+count+' '));
  for(let id=1;id<count;id++) {
    const offset=Number(lines[id+2].slice(0,10));
    assert.ok(raw.startsWith(id+' 0 obj\n',offset));
  }
  assert.equal(get('zip').disabled,true);
  assert.equal(run("crc32(new TextEncoder().encode('123456789'))"),0xcbf43926);
  const archive=await run("zipArchive([0,1,2].map(i=>({name:pngName(i,3),make:()=>new Blob(['page-'+i])})),()=>true)");
  assert.equal(archive.type,'application/zip');
  require('node:child_process').execFileSync('python3',['-c',`
import io, sys, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as report:
    assert report.testzip() is None
    assert report.namelist() == [f'fbclid-redacted-{i+1}-of-3.png' for i in range(3)]
    assert [report.read(n) for n in report.namelist()] == [b'page-0',b'page-1',b'page-2']
`],{input:Buffer.from(await archive.arrayBuffer())});
  await assert.rejects(run("zipArchive(Array(65535),()=>true)"),/zipLimit/);
  assert.equal(await run("zipArchive([{}],()=>false)"),undefined);

  get('example').onclick();
  assert.equal(get('zip').disabled,false);
  const originalCreate=document.createElement;
  let finish;
  document.createElement=()=>({getContext:()=>drawing,toBlob:fn=>{finish=fn}});
  const outdated=get('pdf').onclick();
  get('noReport').onclick();
  finish(new Blob(['cancelled'],{type:'image/jpeg'}));
  await outdated;
  assert.ok(get('pdf').disabled && !get('pageStatus').textContent);
  get('allReport').onclick();
  const pending=get('pdf').onclick();
  assert.ok(get('pdf').disabled && get('zip').disabled);
  assert.match(get('pageStatus').textContent,/PDF.*1 \/ 1/);
  get('clear').onclick();
  finish(new Blob(['cancelled'],{type:'image/jpeg'}));
  await pending;
  assert.ok(get('pdf').disabled);
  document.createElement=originalCreate;
  get('example').onclick();
  document.createElement=()=>({getContext:()=>drawing,toBlob:fn=>{finish=fn}});
  const task=get('zip').onclick();
  assert.ok(get('zip').disabled);
  assert.match(get('pageStatus').textContent,/1 \/ 1/);
  get('clear').onclick();
  finish(new Blob(['cancelled']));
  await task;
  document.createElement=originalCreate;
  assert.equal(get('pageStatus').textContent,'');
  assert.ok(get('zip').disabled);
}
async function checkProfiles() {
  const load=async file=>{
    get('profileFile').files=[file];
    await get('profileFile').onchange();
  };
  const blob=value=>new Blob([JSON.stringify(value)]);
  get('example').onclick();
  get('redact').checked=false;
  get('layout').value='custom';
  get('format').value='csv';
  run("markColumns(['token','format']); reportKeys=['warning_count']; setZipTypes(['json','pdf'])");
  filter('recognized','Facebook','modern');
  const originalDownload=run('download');
  run('download=(blob,name)=>{globalThis.saved=blob;globalThis.filename=name}');
  get('saveProfile').onclick();
  context.download=originalDownload;
  assert.equal(context.filename,'fbclid-export-profile.json');
  const raw=await context.saved.text();
  assert.doesNotMatch(raw,/https|IwY2|payload|private-marker|pageRanges|2024/);
  const profile=JSON.parse(raw);
  assert.deepEqual(profile.fields,['format','token']);
  get('clear').onclick();
  get('language').value='en';
  get('language').onchange();
  assert.equal(profile.redacted,false);
  await load(context.saved);
  assert.equal(get('redact').checked,false);
  assert.match(get('profileStatus').textContent,/Redaction is off/);
  assert.deepEqual(JSON.parse(run('JSON.stringify(exportProfile())')),profile);
  get('redact').checked=true;
  context.confirm=()=>false;
  await load(context.saved);
  assert.ok(get('redact').checked);
  assert.match(get('profileStatus').textContent,/Sensitive fields/);
  assert.deepEqual(JSON.parse(run('JSON.stringify(exportProfile())')),{...profile,redacted:true});
  get('url').value='invalid\n'+sample;
  get('url').oninput();
  get('decode').onclick();
  assert.equal(get('filterCount').textContent,'Matches 1 / 2');
  assert.equal(get('zipTypes').textContent,'JSON, PDF');
  assert.equal(get('format').value,'csv');
  assert.doesNotMatch(run('exportText()'),/,token,|IwY2|https/);
  get('redact').checked=false;
  get('redact').onchange();
  assert.ok(run("controls.get('token').input.checked"));
  screen(true);
  get('language').value='ru';
  get('language').onchange();
  get('resetFilters').onclick();
  await load(context.saved);
  checkPrivate(get('out'));
  assert.match(get('profileStatus').textContent,/Чувствительные поля/);
  assert.equal(get('filterCount').textContent,'Совпадений 1 / 2');
  const state=run('JSON.stringify(exportProfile())');
  for(const file of [new Blob(['{']),new Blob([' '.repeat(16385)]),
      ...[{schema:'other'},{redact:false},{reportFields:['url']},{fields:['__proto__']},
          {zipFormats:['pdf','pdf']},{filters:{...profile.filters,filterResult:'bad'}},
          {layout:'bad'},{format:['md']}].map(change=>blob({...profile,...change}))]) {
    await load(file);
    assert.match(get('profileStatus').textContent,/Не удалось/);
    assert.equal(run('JSON.stringify(exportProfile())'),state);
  }
  const stale=load(context.saved);
  get('clear').onclick();
  await stale;
  assert.equal(get('filterResult').value,'');
  assert.equal(get('profileStatus').textContent,'');
  assert.equal(get('zipTypes').textContent,'PNG');
}
async function checkConfidential() {
  get('clear').onclick();
  get('redact').checked=false;
  get('redact').onchange();
  get('url').value=sample+'&fbclid=omit-me';
  get('decode').onclick();
  filter('clean');
  const original=run('download'), create=document.createElement;
  run("download=(blob,name)=>{globalThis.saved=blob;globalThis.filename=name}");
  document.createElement=()=>context.canvas;
  context.confirm=()=>false;
  context.saved=null;
  for(const id of ['png','pdf','zip']) {
    await get(id).onclick();
    assert.equal(context.saved,null);
  }
  context.confirm=()=>true;
  get('allZip').onclick();
  labels.length=0;
  await get('zip').onclick();
  assert.equal(context.filename,'fbclid-confidential.zip');
  assert.ok(labels.includes('КОНФИДЕНЦИАЛЬНО'));
  assert.ok(labels.join('').includes(sample.split('=')[1]));
  assert.doesNotMatch(labels.join(''),/omit-me/);
  require('node:child_process').execFileSync('python3',['-c',`
import io, sys, json, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
    assert z.testzip() is None
    assert z.namelist()==['fbclid-confidential.'+ext for ext in ('json','csv','md','pdf','png')]
    row=json.loads(z.read(z.namelist()[0]))[0]
    assert not row['redacted'] and row['app_ids'] and row['timestamps'] and row['payload_hex']
    for name in z.namelist()[:3]:
        assert b'IwY2' in z.read(name) and b'omit-me' not in z.read(name)
`],{input:Buffer.from(await context.saved.arrayBuffer())});
  document.createElement=create;
  get('layout').value='custom';
  run("markColumns(['token'])");
  labels.length=0;
  get('previewToggle').onclick();
  assert.match(labels.join(''),/IwY2/);
  assert.doesNotMatch(labels.join(''),/app_id|2024|https/);
  labels.length=0;
  screen(true);
  assert.match(labels.join(''),/ОБЕЗЛИЧЕНО/);
  assert.doesNotMatch(labels.join(''),/IwY2|app_id|2024|https/);
  get('clear').onclick();
  screen(false);
  context.download=original;
}
async function checkLocalProfiles() {
  screen(false);
  const list=get('profileList'), name=get('profileName'), status=get('profileStatus');
  const choose=i=>{list.value=String(i);list.onchange()};
  const save=value=>{name.value=value;get('saveLocal').onclick()};
  const key=run('profileStorageKey');
  assert.ok(get('saveLocal').disabled && !get('loadProfile').disabled);
  let stored=null, fail=false;
  const stepKeys=[legacyKey,sharedKey,...oldKeys,...mergeKeys,stepKey,reportStepKey,zipStepKey];
  context.localStorage={
    getItem(k){
      if(k===historyKey)return historyData;
      if(stepKeys.includes(k)) return preferences.get(k)??null;
      assert.equal(k,key);
      return stored;
    },
    setItem(k,v){
      if(k===historyKey){historyData=v;return}
      if(stepKeys.includes(k)) return preferences.set(k,v);
      assert.equal(k,key);
      if(fail) throw Error();
      stored=v;
    },
    removeItem(k){
      if(stepKeys.includes(k)) return preferences.delete(k);
      assert.equal(k,key);
      if(fail) throw Error();
      stored=null;
    }
  };
  run('refreshLocalProfiles()');
  assert.equal(stored,null);
  assert.ok(!get('saveLocal').disabled && get('applyLocal').disabled);
  get('language').value='en';
  get('language').onchange();
  get('redact').checked=false;
  get('redact').onchange();
  get('url').value=sample+'&secret=private-marker';
  get('decode').onclick();
  filter('recognized','Facebook','modern');
  get('format').value='csv';
  get('layout').value='custom';
  run("markColumns(['token','format']);setZipTypes(['pdf','png'])");
  save('   ');
  assert.match(status.textContent,/Enter a name/);
  assert.equal(stored,null);
  save('  Analysts  ');
  assert.equal(name.value,'Analysts');
  const first=JSON.parse(stored)[0];
  assert.deepEqual(Object.keys(first).sort(),['name','profile']);
  assert.equal(first.profile.redacted,false);
  assert.doesNotMatch(stored,/https|private-marker|IwY2|2024|payload_hex/);
  get('clear').onclick();
  assert.ok(get('applyLocal').disabled);
  get('redact').checked=true;
  get('redact').onchange();
  context.confirm=()=>false;
  save('ANALYSTS');
  assert.deepEqual(JSON.parse(stored),[first]);
  save('Публикация');
  name.value='analysts';
  get('renameLocal').onclick();
  assert.match(status.textContent,/already/);
  assert.equal(JSON.parse(stored)[1].name,'Публикация');
  choose(1);
  name.value='Reports';
  get('renameLocal').onclick();
  assert.deepEqual(JSON.parse(stored)[0],{...first,name:'Reports'});
  run('refreshLocalProfiles()');
  assert.equal(list.children.length,3);
  choose(1);
  assert.equal(get('format').value,'json');
  get('applyLocal').onclick();
  assert.ok(get('redact').checked);
  assert.equal(get('format').value,'csv');
  assert.equal(get('filterPlatform').value,'Facebook');
  context.confirm=()=>true;
  get('applyLocal').onclick();
  assert.ok(!get('redact').checked);
  assert.deepEqual(JSON.parse(run('JSON.stringify(exportProfile())')),first.profile);
  screen(true);
  assert.equal(name.value,'');
  assert.doesNotMatch(JSON.stringify(list),/Reports|Публикация/);
  choose(1);
  get('applyLocal').onclick();
  assert.ok(get('redact').checked);
  get('language').value='ru';
  get('language').onchange();
  assert.equal(list.children[1].textContent,'Профиль 1');
  screen(false);
  choose(1);
  context.confirm=()=>false;
  get('deleteLocal').onclick();
  assert.equal(JSON.parse(stored).length,2);
  context.confirm=()=>true;
  fail=true;
  get('deleteLocal').onclick();
  assert.match(status.textContent,/сохранить изменения/);
  assert.equal(list.children.length,3);
  fail=false;
  get('deleteLocal').onclick();
  assert.equal(JSON.parse(stored)[0].name,'Публикация');
  assert.equal(get('format').value,'csv');
  save('Публикация');
  assert.equal(JSON.parse(stored)[0].profile.format,'csv');
  choose(1);
  get('deleteLocal').onclick();
  assert.equal(stored,null);
  stored=JSON.stringify([first]);
  save('Stale');
  assert.match(status.textContent,/изменился/);
  assert.deepEqual(JSON.parse(stored),[first]);
  const load=async value=>{
    get('profilesFile').files=[new Blob([JSON.stringify(value)])];
    await get('profilesFile').onchange();
  };
  const incoming={schema:'fbclid-profiles/v1',profiles:[
    {name:'New',profile:first.profile},
    {name:'ANALYSTS',profile:{...first.profile,format:'md'}}
  ]};
  const original=stored;
  for(const invalid of [{...incoming,schema:'other'}, {...incoming,input:'private-marker'},
      {...incoming,profiles:[...incoming.profiles,first]},
      {...incoming,profiles:[first,{name:'Other',profile:{...first.profile,secret:'bad'}}]}]) {
    await load(invalid);
    assert.equal(stored,original);
    assert.match(status.textContent,/Не удалось импортировать/);
  }
  context.confirm=()=>false;
  await load(incoming);
  get('finishTransfer').onclick();
  assert.match(status.textContent,/отменён/);
  assert.equal(stored,original);
  context.confirm=()=>true;
  fail=true;
  await load(incoming);
  get('finishTransfer').onclick();
  assert.equal(stored,original);
  assert.equal(list.children.length,2);
  fail=false;
  const active=run('JSON.stringify(exportProfile())');
  await load(incoming);
  get('finishTransfer').onclick();
  assert.match(status.textContent,/импортированы/);
  assert.equal(run('JSON.stringify(exportProfile())'),active);
  assert.deepEqual(JSON.parse(stored).map(e=>e.name),['ANALYSTS','New']);
  assert.equal(JSON.parse(stored)[0].profile.format,'md');
  const choosePolicy=policy=>{
    get('conflictPolicy').value=policy;
    get('conflictPolicy').onchange();
  };
  const selectTransfer=i=>{
    const input=run('transfer.choices['+i+'].input');
    input.checked=true;
    input.onchange();
  };
  const originalDownload=run('download');
  run('download=blob=>globalThis.saved=blob');
  get('chooseExport').onclick();
  get('noTransfer').onclick();
  assert.ok(get('finishTransfer').disabled);
  selectTransfer(1);
  get('finishTransfer').onclick();
  assert.deepEqual(JSON.parse(await context.saved.text()).profiles,[incoming.profiles[0]]);
  context.download=originalDownload;
  const more={...incoming,profiles:[...incoming.profiles,{name:'New (2)',profile:first.profile}]};
  const savedBefore=stored;
  await load(more);
  assert.equal(stored,savedBefore);
  choosePolicy('error');
  get('finishTransfer').onclick();
  assert.match(status.textContent,/Совпадение имён/);
  assert.equal(stored,savedBefore);
  choosePolicy('rename');
  assert.equal(run('transfer.choices[0].note.textContent'),'→ New (3)');
  get('noTransfer').onclick();
  selectTransfer(0);
  assert.equal(run('transfer.choices[0].note.textContent'),'→ New (2)');
  get('language').value='en';
  get('language').onchange();
  assert.equal(run('transfer.choices[1].input.checked'),false);
  assert.match(get('transferCount').textContent,/1 \/ 3/);
  get('cancelTransfer').onclick();
  assert.equal(stored,savedBefore);
  await load(more);
  choosePolicy('skip');
  get('finishTransfer').onclick();
  assert.deepEqual(JSON.parse(stored).map(e=>e.name),['ANALYSTS','New','New (2)']);
  await load(more);
  choosePolicy('rename');
  get('noTransfer').onclick();
  selectTransfer(0);
  get('finishTransfer').onclick();
  assert.deepEqual(JSON.parse(stored).map(e=>e.name),['ANALYSTS','New','New (2)','New (3)']);
  assert.equal(run("copyName('x'.repeat(75)+'😀abc',new Set())"),'x'.repeat(75)+' (2)');
  screen(true);
  await load(more);
  choosePolicy('rename');
  assert.doesNotMatch(JSON.stringify(get('transferChoices')),/ANALYSTS|New/);
  get('cancelTransfer').onclick();
  screen(false);
  get('language').value='ru';
  get('language').onchange();
  const stale=load({...incoming,profiles:[{name:'stale',profile:first.profile}]});
  get('clear').onclick();
  await stale;
  assert.equal(JSON.parse(stored).length,4);
  assert.ok(get('transfer').hidden);
  const changed={...first.profile,format:'csv',redacted:!first.profile.redacted};
  await load({...more,profiles:[{name:'New',profile:changed},...more.profiles.slice(1)]});
  const override=(i,value)=>{
    const select=run('transfer.choices['+i+'].controls.select');
    select.value=value;
    select.onchange();
  };
  const beforeMixed=stored;
  choosePolicy('skip');
  override(0,'replace');
  override(1,'rename');
  override(2,'error');
  assert.match(JSON.stringify(get('transferChoices')),/Обезличивание/);
  get('finishTransfer').onclick();
  assert.equal(stored,beforeMixed);
  get('language').value='en';
  get('language').onchange();
  assert.match(JSON.stringify(get('transferChoices')),/Redaction/);
  assert.match(JSON.stringify(get('transferChoices')),/Identical settings/);
  assert.equal(run('transfer.choices[1].controls.select.value'),'rename');
  override(2,'');
  context.confirm=message=>{assert.match(message,/\(1\)/);return true};
  get('finishTransfer').onclick();
  const mixed=JSON.parse(stored);
  assert.equal(mixed.length,5);
  assert.deepEqual(mixed.find(e=>e.name==='New').profile,changed);
  assert.equal(mixed[4].name,'ANALYSTS (2)');
  const {redacted,...legacy}=run('exportProfile()');
  legacy.schema='fbclid-export/v1';
  assert.equal(run('profileChanges')(legacy,{...legacy,schema:'fbclid-export/v2',redacted:true}).length,0);
  get('language').value='ru';
  get('language').onchange();
  const beforeMerge=stored;
  const edited={...changed,format:'md',redacted:!changed.redacted,
    filters:{...changed.filters,filterResult:changed.filters.filterResult?'':'clean'}};
  await load({...incoming,profiles:[{name:'NEW',profile:edited},incoming.profiles[1]]});
  choosePolicy('merge');
  get('finishTransfer').onclick();
  assert.equal(stored,beforeMerge);
  assert.match(status.textContent,/Нет изменений/);
  const descendants=node=>node.children.flatMap(child=>[child,...descendants(child)]);
  const panel=()=>run('transfer.choices[0].controls.panel');
  const source=key=>descendants(panel()).find(node=>node.dataset.setting===key);
  for(const key of ['format','filterResult']) {
    const control=source(key);
    assert.equal(control.value,'saved');
    control.value='incoming';
    control.onchange();
  }
  override(0,'skip');
  override(0,'merge');
  get('language').value='en';
  get('language').onchange();
  assert.equal(source('redacted').value,'saved');
  assert.equal(source('format').value,'incoming');
  context.confirm=()=>false;
  get('finishTransfer').onclick();
  assert.equal(stored,beforeMerge);
  context.confirm=message=>{assert.match(message,/\(1\)/);return true};
  get('finishTransfer').onclick();
  assert.deepEqual(JSON.parse(stored).find(e=>e.name==='New').profile,
    {...edited,redacted:changed.redacted});
  const base={...edited,fields:['platform','token'],reportFields:['format','platform'],zipFormats:['png','csv']};
  stored=JSON.stringify([{name:'Lists',profile:base}]);
  run('refreshLocalProfiles()');
  const lists={...base,fields:['url','platform'],zipFormats:['pdf','csv']};
  await load({...incoming,profiles:[{name:'Lists',profile:lists}]});
  choosePolicy('merge');
  const itemRow=(key,value)=>{
    const line=descendants(panel()).find(node=>node.children.includes(source(key)));
    const item=descendants(line).find(input=>input.type==='checkbox' && input.value===value);
    const row=descendants(line).find(node=>node.children[0]?.children[0]===item);
    return {item,row,up:row.children[1],down:row.children[2],handle:row.children[3]};
  };
  const toggle=(key,value)=>{
    const {item}=itemRow(key,value);
    item.checked=!item.checked;
    item.onchange();
  };
  const pick=(key,value)=>{
    const control=source(key);
    control.value=value;
    control.onchange();
  };
  for(const key of ['fields','reportFields','zipFormats']) pick(key,'custom');
  toggle('fields','platform');
  toggle('fields','url');
  toggle('zipFormats','pdf');
  assert.ok(itemRow('fields','token').up.disabled);
  assert.ok(itemRow('fields','url').down.disabled);
  assert.ok(itemRow('fields','platform').handle.hidden);
  altMove(itemRow('fields','platform'),'Home',{},false);
  altMove(itemRow('fields','platform'),'ArrowDown',{},false);
  altMove(itemRow('fields','token'),'ArrowUp',{},false);
  altMove(itemRow('fields','url'),'ArrowDown',{},false);
  const bounds=(top,bottom)=>({left:0,right:300,top,bottom});
  get('transferChoices').getBoundingClientRect=()=>bounds(0,400);
  context.innerHeight=500;
  const events=new Map();
  document.addEventListener=(name,fn)=>events.set(name,fn);
  document.removeEventListener=name=>events.delete(name);
  function drag(key,values,from,to,action='drop') {
    const container={controls:'choices',reportControls:'reportChoices',zipControls:'zipChoices'}[key];
    if(container) get(container).getBoundingClientRect=()=>bounds(0,400);
    const entries=values.map(value=>{
      if(!container) return itemRow(key,value);
      const {row,actions}=run(key).get(value);
      return {row,handle:actions.handle};
    });
    entries.forEach(({row},i)=>row.getBoundingClientRect=()=>bounds(80+i*60,140+i*60));
    const {handle}=entries[from];
    let capture=false;
    handle.isConnected=true;
    handle.setPointerCapture=()=>{capture=true};
    handle.hasPointerCapture=()=>capture;
    handle.releasePointerCapture=()=>{capture=false};
    const pointer=i=>({isPrimary:true,pointerId:2,button:0,pointerType:'touch',
      clientX:30,clientY:110+i*60,preventDefault(){}});
    handle.onpointerdown(pointer(from));
    handle.onpointermove(pointer(to));
    assert.equal(entries[to].row.dataset.drop,from<to?'after':'before');
    if(action==='escape') events.get('keydown')({key:'Escape'});
    else if(action==='cancel') handle.onpointercancel(pointer(to));
    else if(action==='outside') handle.onpointerup({...pointer(to),clientX:320});
    else handle.onpointerup(pointer(to));
    assert.equal(capture,false);
    assert.equal(events.size,0);
    assert.equal(entries[to].row.dataset.drop,undefined);
    assert.equal(entries[from].row.dataset.dragging,undefined);
  }
  for(const action of ['escape','cancel','outside']) {
    drag('fields',['token','url'],1,0,action);
    assert.ok(itemRow('fields','token').up.disabled);
  }
  drag('fields',['token','url'],1,0);
  drag('reportFields',['format','platform'],0,1);
  drag('zipFormats',['png','csv','pdf'],2,0);
  const mergeReset=descendants(panel()).find(node=>node.dataset.resetOrder==='zipFormats');
  assert.equal(mergeReset.textContent,'Reset order');
  mergeReset.onclick();
  assert.ok(mergeReset.disabled);
  const mergeButton=(key,action)=>descendants(panel()).find(node=>node.dataset[action+'Order']===key);
  const mergeScope=key=>descendants(panel()).find(node=>node.className==='mergeItems' &&
    descendants(node).includes(mergeButton(key,'undo')));
  shortcut(mergeScope('zipFormats'),{ctrlKey:false,metaKey:true});
  assert.ok(itemRow('zipFormats','pdf').up.disabled);
  shortcut(mergeScope('zipFormats'),{ctrlKey:false,metaKey:true,shiftKey:true});
  assert.ok(mergeReset.disabled);
  assert.ok(itemRow('zipFormats','csv').up.disabled);
  assert.ok(itemRow('zipFormats','png').down.disabled);
  const mergeStep=descendants(mergeScope('zipFormats')).find(node=>node.className==='pageStep');
  const beforeStep=stored;
  const mergeFields=descendants(mergeScope('fields')).find(node=>node.className==='pageStep');
  mergeFields.value='6';
  mergeFields.onchange();
  assert.equal(preferences.get(mergeKeys[0]),'6');
  const reportStep=descendants(mergeScope('reportFields')).find(node=>node.className==='pageStep');
  reportStep.value='2';
  reportStep.onchange();
  assert.equal(preferences.get(mergeKeys[1]),'2');
  mergeStep.value='1';
  mergeStep.onchange();
  assert.equal(preferences.get(mergeKeys[2]),'1');
  assert.equal(run('pageSteps.merge.reportFields.value'),2);
  reportStep.value='5';
  reportStep.onchange();
  assert.equal(preferences.get(mergeKeys[2]),'1');
  assert.equal(run('pageSteps.merge.fields.value'),6);
  for(const list of ['fields','reportFields','zipFormats'])
    assert.equal(run('pageSteps.export.'+list+'.value'),5);
  mergeFields.value='5';
  mergeFields.onchange();
  assert.equal(run('pageSteps.merge.zipFormats.value'),1);
  undoSteps.onclick();
  assert.equal(run('pageSteps.merge.fields.value'),6);
  redoSteps.onclick();
  assert.equal(run('pageSteps.merge.fields.value'),5);
  assert.equal(stored,beforeStep);
  altMove(itemRow('zipFormats','png'),'PageUp');
  assert.ok(!itemRow('zipFormats','png').up.disabled && !itemRow('zipFormats','png').down.disabled);
  altMove(itemRow('zipFormats','png'),'PageDown');
  assert.ok(mergeReset.disabled);
  mergeStep.value='5';
  mergeStep.onchange();
  assert.equal(preferences.size,0);
  assert.equal(stored,beforeStep);
  altMove(itemRow('fields','platform'),'PageUp',{},false);
  altMove(itemRow('zipFormats','png'),'PageUp');
  assert.ok(itemRow('zipFormats','png').up.disabled);
  altMove(itemRow('zipFormats','png'),'PageUp');
  shortcut(mergeScope('zipFormats'));
  assert.ok(mergeReset.disabled);
  shortcut(mergeScope('zipFormats'),{shiftKey:true});
  altMove(itemRow('zipFormats','png'),'PageDown');
  assert.ok(mergeReset.disabled);
  altMove(itemRow('zipFormats','png'),'Home');
  assert.ok(itemRow('zipFormats','png').up.disabled);
  altMove(itemRow('zipFormats','png'),'End');
  assert.ok(mergeReset.disabled);
  shortcut(mergeScope('zipFormats'));
  assert.ok(itemRow('zipFormats','png').up.disabled);
  shortcut(mergeScope('zipFormats'),{shiftKey:true});
  assert.ok(mergeReset.disabled);
  altMove(itemRow('zipFormats','png'),'ArrowUp');
  itemRow('zipFormats','png').up.onclick();
  drag('zipFormats',['png','csv','pdf'],2,0);
  pick('fields','incoming');
  pick('fields','custom');
  get('language').value='ru';
  get('language').onchange();
  assert.equal(source('fields').value,'custom');
  assert.match(itemRow('fields','url').handle.title,/Перетащить/);
  assert.equal(mergeButton('fields','undo').textContent,'Отменить');
  shortcut(mergeScope('fields'),{key:'я'});
  assert.ok(itemRow('fields','token').up.disabled);
  assert.ok(itemRow('reportFields','platform').up.disabled);
  mergeButton('fields','undo').onclick();
  assert.ok(!itemRow('fields','url').item.checked);
  mergeButton('fields','undo').onclick();
  assert.ok(itemRow('fields','platform').item.checked);
  assert.ok(mergeButton('fields','undo').disabled);
  assert.ok(itemRow('zipFormats','pdf').item.checked);
  for(let i=0;i<3;i++) mergeButton('fields','redo').onclick();
  assert.ok(!itemRow('fields','platform').item.checked);
  assert.ok(itemRow('fields','url').item.checked);
  assert.ok(itemRow('fields','url').up.disabled);
  shortcut(mergeScope('reportFields'));
  altMove(itemRow('reportFields','format'),'ArrowDown');
  assert.ok(mergeButton('reportFields','redo').disabled);
  for(const [key,value] of [['reportFields','platform'],['zipFormats','csv']]) {
    toggle(key,value);
    assert.ok(!itemRow(key,value).item.checked);
    mergeButton(key,'undo').onclick();
    assert.ok(itemRow(key,value).item.checked);
    mergeButton(key,'redo').onclick();
    assert.ok(!itemRow(key,value).item.checked);
    mergeButton(key,'undo').onclick();
  }
  assert.match(JSON.stringify(get('transferChoices')),/Только из файла/);
  get('finishTransfer').onclick();
  const reordered={...base,fields:['url','token'],reportFields:['platform','format'],zipFormats:['pdf','png','csv']};
  assert.deepEqual(JSON.parse(stored)[0].profile,reordered);
  context.confirm=()=>true;
  run('applyProfile(localEntries[0].profile)');
  assert.deepEqual(JSON.parse(run('JSON.stringify(exportProfile())')),reordered);
  for(const list of ['fields','reportFields','zipFormats'])
    for(const action of ['undo','redo']) assert.ok(get(action+'Order-'+list).disabled);
  assert.equal(get('zipTypes').textContent,'PDF, PNG, CSV');
  // Ordinary export shares the gesture, but must not edit the applied profile.
  const beforeOrder=stored;
  get('clear').onclick();
  get('redact').checked=true;
  get('redact').onchange();
  get('layout').value='custom';
  get('layout').onchange();
  get('url').value=Array(22).fill(sample).join('\n');
  get('decode').onclick();
  get('pageChoices').children[0].children[0].checked=false;
  get('pageChoices').children[0].children[0].onchange();
  get('allZip').onclick();
  drag('controls',summary,1,0,'escape');
  assert.deepEqual([...run('selectedFields()')],summary);
  const formatRow=run("controls.get('format')");
  for(const options of [{altKey:false},{ctrlKey:true},{metaKey:true},{shiftKey:true},
      {defaultPrevented:true},{isComposing:true},{target:get('url')}])
    altMove(formatRow,'ArrowUp',options,false);
  altMove(formatRow,'ArrowLeft',{},false);
  altMove(run("controls.get('token')"),'ArrowDown',{},false);
  assert.ok(get('undoOrder-fields').disabled);
  altMove(run("controls.get('token')"),'Home',{},false);
  altMove(formatRow,'End',{shiftKey:true},false);
  altMove(formatRow,'End',{target:formatRow.actions.down});
  assert.deepEqual([...run('selectedFields()')],summary.filter(k=>k!=='format').concat('format'));
  altMove(formatRow,'End');
  shortcut(get('columns'));
  assert.deepEqual([...run('selectedFields()')],summary);
  assert.ok(get('undoOrder-fields').disabled);
  shortcut(get('columns'),{shiftKey:true});
  altMove(formatRow,'Home');
  assert.deepEqual([...run('selectedFields()')],['format',...summary.filter(k=>k!=='format')]);
  shortcut(get('columns'));
  shortcut(get('columns'));
  drag('controls',summary,1,0);
  drag('reportControls',summary,4,0);
  drag('zipControls',['json','csv','md','pdf','png'],3,0);
  assert.deepEqual([...run('exportPages')],[1]);
  assert.ok(run("controls.get('token').actions.handle.hidden"));
  assert.ok(run("controls.get('format').actions.up.disabled"));
  assert.match(run("controls.get('format').actions.down.title"),/Переместить ниже/);
  get('language').value='en';
  get('language').onchange();
  assert.match(run("controls.get('format').actions.down.title"),/Move down/);
  altMove(run("zipControls.get('png')"),'ArrowUp');
  altMove(run("reportControls.get('warning_count')"),'ArrowDown');
  const normal=JSON.parse(run('JSON.stringify(exportProfile())'));
  assert.deepEqual(normal.fields,['format','platform',...summary.slice(2)]);
  assert.deepEqual(normal.reportFields,['platform','warning_count','format','structure_valid','field_count']);
  assert.deepEqual(normal.zipFormats,['pdf','json','csv','png','md']);
  assert.deepEqual(Object.keys(JSON.parse(run('exportText()'))[0]),[...metadata,...normal.fields]);
  assert.deepEqual([...run('visualKeys()')],normal.reportFields);
  for(const options of [{ctrlKey:false},{altKey:true},{metaKey:true},{isComposing:true},
      {defaultPrevented:true},{key:'x',code:'KeyX'},{target:{isContentEditable:true}},
      {target:{matches:()=>true}},{shiftKey:true}]) shortcut(get('columns'),options,false);
  shortcut(get('columns'),{code:'',key:'я'});
  assert.deepEqual([...run('selectedFields()')],summary);
  assert.ok(get('undoOrder-fields').disabled);
  assert.deepEqual([...run('visualKeys()')],normal.reportFields);
  shortcut(get('columns'),{},false);
  shortcut(get('columns'),{shiftKey:true,key:'Я'});
  assert.deepEqual([...run('selectedFields()')],normal.fields);
  shortcut(get('zipFormats'),{metaKey:true,ctrlKey:false});
  get('undoOrder-zipFormats').onclick();
  assert.deepEqual([...run('zipTypes')],['json','csv','md','pdf','png']);
  shortcut(get('zipFormats'),{metaKey:true,ctrlKey:false,shiftKey:true});
  get('redoOrder-zipFormats').onclick();
  assert.deepEqual([...run('zipTypes')],normal.zipFormats);
  get('resetOrder-fields').onclick();
  assert.deepEqual([...run('selectedFields()')],summary);
  assert.deepEqual([...run('visualKeys()')],normal.reportFields);
  get('resetOrder-reportFields').onclick();
  assert.deepEqual([...run('visualKeys()')],summary);
  shortcut(get('reportFields'),{metaKey:true,ctrlKey:false});
  assert.deepEqual([...run('visualKeys()')],normal.reportFields);
  shortcut(get('reportFields'),{metaKey:true,ctrlKey:false,shiftKey:true});
  assert.deepEqual([...run('visualKeys()')],summary);
  assert.deepEqual([...run('zipTypes')],normal.zipFormats);
  get('resetOrder-zipFormats').onclick();
  assert.deepEqual([...run('zipTypes')],['json','csv','md','pdf','png']);
  assert.deepEqual([...run('exportPages')],[1]);
  for(const list of ['fields','reportFields','zipFormats']) assert.ok(get('resetOrder-'+list).disabled);
  get('undoOrder-fields').onclick();
  altMove(formatRow,'ArrowDown',{target:formatRow.actions.down});
  assert.ok(get('redoOrder-fields').disabled);
  for(const [key,group,map,first] of [
    ['fields','Columns','controls','platform'],
    ['reportFields','Report','reportControls','platform'],
    ['zipFormats','Zip','zipControls','json']
  ]) {
    const values=()=>JSON.parse(run('JSON.stringify(exportProfile())'))[key];
    const before=values();
    const undo=get('undoOrder-'+key),redo=get('redoOrder-'+key);
    get('no'+group).onclick();
    assert.deepEqual(values(),[]);
    assert.ok(!undo.disabled);
    undo.onclick();
    assert.deepEqual(values(),before);
    redo.onclick();
    assert.deepEqual(values(),[]);
    get('all'+group).onclick();
    assert.deepEqual(values(),before);
    undo.onclick();
    assert.deepEqual(values(),[]);
    const {input}=run(map).get(first);
    input.checked=true;
    input.onchange();
    assert.deepEqual(values(),[first]);
    assert.ok(redo.disabled);
    undo.onclick();
    assert.ok(!input.checked);
    get('language').value='ru';
    get('language').onchange();
    redo.onclick();
    assert.deepEqual(values(),[first]);
    assert.ok(input.checked);
  }
  assert.ok(!get('undoOrder-zipFormats').disabled);
  assert.deepEqual([...run('exportPages')],[1]);
  assert.equal(stored,beforeOrder);
  get('clear').onclick();
  assert.deepEqual([...run('selectedFields()')],summary);
  run('applyProfile(localEntries[0].profile)');
  assert.deepEqual(JSON.parse(run('JSON.stringify(exportProfile())')),reordered);
  for(const list of ['fields','reportFields','zipFormats'])
    for(const action of ['undo','redo']) assert.ok(get(action+'Order-'+list).disabled);
  get('example').onclick();
  get('layout').value='custom';
  get('layout').onchange();
  run("controls.get('token').actions.up.onclick()");
  assert.deepEqual([...run('visualKeys()')],['token','url']);
  get('resetOrder-fields').onclick();
  get('resetOrder-zipFormats').onclick();
  assert.deepEqual([...run('visualKeys()')],['url','token']);
  assert.deepEqual([...run('zipTypes')],['csv','pdf','png']);
  assert.equal(get('pngPage').value,'0');
  run("controls.get('token').input.checked=false;controls.get('token').input.onchange()");
  assert.ok(!get('undoOrder-fields').disabled);
  get('redact').checked=true;
  get('redact').onchange();
  assert.ok(get('undoOrder-fields').disabled && get('redoOrder-fields').disabled);
  assert.deepEqual([...run('selectedFields()')],[]);
  assert.equal(stored,beforeOrder);
  const merge=run('mergeSettings');
  assert.equal(merge(legacy,edited,new Map([['format','incoming']])).redacted,true);
  assert.equal(merge({...edited,redacted:false},legacy,new Map([['redacted','incoming']])).redacted,true);
  get('language').value='ru';
  get('language').onchange();
  stored='[{"name":"X","profile":{"input":"bad"}}]';
  run('refreshLocalProfiles()');
  assert.ok(get('saveLocal').disabled && !get('saveProfile').disabled);
  assert.match(get('localNotice').textContent,/прочитать профили/);
  assert.match(stored,/bad/);
}
checkArchive().then(checkConfidential).then(checkProfiles).then(checkLocalProfiles).catch(error=>{console.error(error);process.exitCode=1});
