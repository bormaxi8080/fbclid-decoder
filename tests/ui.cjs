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
get('exports').dataset.version=page.match(/id="exports" data-version="([0-9.]+)"/)[1];
get('redact').checked=true;
const document = {querySelectorAll:()=>[],getElementById:get, documentElement:{}, createElement:()=>new Element()};
const context = vm.createContext({document, URL, atob, confirm:()=>false});
const run = code=>vm.runInContext(code,context);
const inline = html=>html.match(/<script>([\s\S]*?)<\/script>/)[1];
if (page.includes('./assets/decoder.js')) {
  const js=fs.readFileSync(require('node:path').join(require('node:path').dirname(filename),'assets/decoder.js'),'utf8');
  assert.equal(js,inline(fs.readFileSync('fbclid_decoder_en.html','utf8')));
  assert.match(page,/connect-src 'none'/);
  assert.doesNotMatch(js,/localStorage|sessionStorage|indexedDB|fetch\(|XMLHttpRequest|sendBeacon|document\.cookie|location\./);
  run(js);
} else run(inline(page));
get('example').onclick();
assert.match(JSON.stringify(get('out')),/0–7/);
get('language').value='ru';
get('language').onchange();
assert.match(JSON.stringify(get('out')),/Предполагаемое время клика/);
get('redact').checked=true;
assert.equal(JSON.parse(run('exportText()')).redacted,true);
get('redact').checked=false;
assert.equal(run('exportText()'),undefined);
get('url').value='invalid';
get('decode').onclick();
assert.equal(get('copy').disabled,true);
assert.match(JSON.stringify(get('out')),/Введите/);
get('clear').onclick();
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
const sensitive=['url','token','fields','warnings','trailer','aem'];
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
