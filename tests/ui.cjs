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
