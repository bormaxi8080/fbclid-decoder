// Run the actual standalone script against a small, in-memory DOM.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const page = fs.readFileSync(process.argv[2] || 'fbclid_decoder_en.html','utf8');
class Element {
  children = [];
  append(child){ this.children.push(child); }
  replaceChildren(){ this.children=[]; }
  get childElementCount(){ return this.children.length; }
  addEventListener(){}
  querySelector(){ return new Element(); }
}
const elements = new Map(Array.from(page.matchAll(/ id="([^"]+)"/g),m=>[m[1],new Element()]));
const get = key=>elements.get(key);
const document = {getElementById:get, documentElement:{}, createElement:()=>new Element()};
const context = vm.createContext({document, URL, atob, confirm:()=>false});
const run = code=>vm.runInContext(code,context);
run(page.match(/<script>([\s\S]*?)<\/script>/)[1]);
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
