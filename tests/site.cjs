// CI-only browser tests. Serve the allowlisted build at the actual project prefix.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require('playwright-core');
const prefix = '/fbclid-decoder/';
const version = fs.readFileSync('VERSION','utf8').trim();
const root = 'build/site';
const types = {html:'text/html',js:'text/javascript',css:'text/css',svg:'image/svg+xml',png:'image/png'};
const server = http.createServer((req,res)=>{
  const name = req.url.slice(prefix.length) || 'index.html';
  if(!req.url.startsWith(prefix) || !/^(index\.html|assets\/[a-z.-]+)$/.test(name) ||
      !fs.existsSync(path.join(root,name))) return res.writeHead(404).end();
  res.setHeader('Content-Type',types[name.split('.').pop()]);
  fs.createReadStream(path.join(root,name)).pipe(res);
});

async function test(browser,url,width,scale) {
  const ctx=await browser.newContext({viewport:{width,height:900},colorScheme:'dark'});
  const page=await ctx.newPage();
  const errors=[],requests=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('response',r=>{if(!r.ok()) errors.push(r.status())});
  page.on('request',r=>requests.push(r.url()));
  await page.goto(url);
  assert.ok((await page.locator('.eyebrow').innerText()).includes('v'+version));
  assert.ok(requests.every(u=>u.startsWith(url)));
  assert.deepEqual(await page.evaluate(()=>Array.from(document.links).filter(a=>
    a.hash && a.origin===location.origin && !document.getElementById(a.hash.slice(1))).map(a=>a.href)),[]);
  assert.equal(await page.locator('.downloads a').count(),3);
  for(const a of await page.locator('.downloads a').all())
    assert.ok((await a.getAttribute('href')).includes('/download/v'+version+'/'));
  await page.keyboard.press('Tab');
  assert.ok(await page.evaluate(()=>document.activeElement.matches(':focus-visible')));
  await page.evaluate(scale=>document.documentElement.style.fontSize=scale+'%',scale);
  const initial=page.url();
  const versions=Array.from(fs.readFileSync('CHANGELOG.md','utf8').matchAll(/^## \[([0-9.]+)\]/gm),m=>'v'+m[1]);
  const visibleVersions=()=>page.locator('#history ~ h3 a, #olderReleases[open] h3 a').allTextContents();
  assert.deepEqual(await visibleVersions(),versions.slice(0,10));
  assert.ok(await page.isHidden('#olderReleases h3:first-of-type'));
  await page.click('#olderReleases summary');
  assert.deepEqual(await visibleVersions(),versions);
  assert.match(await page.innerText('#olderReleases summary'),/Hide earlier releases/);
  await page.click('#olderReleases summary');
  assert.deepEqual(await visibleVersions(),versions.slice(0,10));
  async function previewBytes() {
    const url=await page.locator('#previewCanvas').evaluate(canvas=>new Promise(resolve=>{
      canvas.toBlob(blob=>{
        const reader=new FileReader();
        reader.onload=()=>resolve(reader.result);
        reader.readAsDataURL(blob);
      });
    }));
    return Buffer.from(url.split(',')[1],'base64');
  }
  async function png(height,name='fbclid-redacted.png') {
    const ready=page.waitForEvent('download');
    await page.click('#png');
    const file=await ready;
    assert.equal(file.suggestedFilename(),name);
    const bytes=fs.readFileSync(await file.path());
    assert.equal(bytes.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
    assert.equal(bytes.readUInt32BE(16),1440);
    assert.equal(bytes.readUInt32BE(20),height);
    assert.ok(bytes.length>5000);
    return bytes;
  }
  async function pdf(heights) {
    const ready=page.waitForEvent('download');
    await page.click('#pdf');
    const file=await ready;
    assert.equal(file.suggestedFilename(),'fbclid-redacted.pdf');
    const bytes=fs.readFileSync(await file.path());
    const raw=bytes.toString('latin1');
    assert.ok(raw.startsWith('%PDF-1.4'));
    assert.match(raw,/\/ToUnicode \d+ 0 R/);
    assert.equal(raw.match(/\n3 Tr\n/g).length,heights.length);
    assert.equal(raw.match(/\/Type \/Page /g).length,heights.length);
    assert.deepEqual(Array.from(raw.matchAll(/\/Subtype \/Image \/Width 1440 \/Height (\d+)/g),
      match=>Number(match[1])),heights);
    return bytes;
  }
  async function zip(pages,bundle=false) {
    const ready=page.waitForEvent('download');
    await page.click('#zip');
    const file=await ready;
    assert.equal(file.suggestedFilename(),'fbclid-redacted.zip');
    const bytes=fs.readFileSync(await file.path());
    const entries=JSON.parse(execFileSync('python3',['-c',`
import hashlib, io, json, sys, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as data:
    assert data.testzip() is None and not data.comment
    assert all(not f.extra and not f.comment and f.date_time == (1980,1,1,0,0,0) for f in data.infolist())
    files=data.infolist()
    if ${bundle?'True':'False'}:
        assert data.namelist()[:3] == ['fbclid-redacted.'+ext for ext in ('json','csv','md')]
        rows=json.loads(data.read(files[0]))
        assert [r['row'] for r in rows] == list(range(1,21))+[41]
        assert all(r['redacted'] and r['format']=='modern' and 'platform' not in r for r in rows)
        files=files[3:]
    print(json.dumps([[f.filename,hashlib.sha256(data.read(f)).hexdigest()] for f in files]))
`],{input:bytes,encoding:'utf8'}));
    assert.deepEqual(entries,pages.map(([name,body])=>[name,createHash('sha256').update(body).digest('hex')]));
    return bytes;
  }
  assert.ok(await page.isDisabled('#zip'));
  assert.ok(await page.isDisabled('#pdf'));
  assert.ok(await page.isDisabled('#png'));
  assert.ok(!await page.isChecked('#redact'));
  requests.length=0;
  await ctx.setOffline(true);
  for(const theme of ['light','dark']){
    await page.click('#theme');
    assert.equal(await page.locator('body').getAttribute('data-theme'),theme);
    await page.click('#example');
    assert.match(await page.locator('#out').innerText(),/2024-01-02T20:29:36Z/);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    assert.deepEqual(await page.evaluate(()=>Array.from(document.querySelectorAll('button, select, nav a, #exports label'))
      .filter(el=>el.getClientRects().length && el.getBoundingClientRect().height<44).map(el=>el.id||el.textContent)),[]);
    const sample=await page.inputValue('#url');
    if(width===1280 && scale===100 && theme==='light') {
      await page.click('#previewToggle');
      assert.match(await page.innerText('#previewStatus'),/Confidential/);
      const height=await page.locator('#previewCanvas').evaluate(c=>c.height);
      page.once('dialog', dialog=>dialog.accept());
      assert.deepEqual(await png(height,'fbclid-confidential.png'),await previewBytes());
      await page.click('#previewToggle');
    }
    await page.fill('#url',sample+'&padding='+'x'.repeat(4000));
    await page.click('#decode');
    assert.equal(await page.locator('#out section').count(),1);
    await page.locator('#out details').last().locator('summary').click();
    await page.check('#screenMode');
    const checkScreen=async()=>{
      assert.equal(await page.inputValue('#url'),'');
      assert.equal(await page.locator('#out pre, #out table').count(),0);
      const text=await page.locator('#out').textContent();
      assert.ok(!text.includes(sample.split('=')[1]) && !text.includes('padding='));
      assert.doesNotMatch(text,/2024-01-02T20:29:36Z|payload_hex|app_id|636c636b00015180/);
      assert.ok(await page.isDisabled('#redact') && await page.isChecked('#redact'));
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    };
    await checkScreen();
    assert.match(await page.innerText('#out'),/Field count: 3/);
    const checkPng=width===1280 && scale===100 && theme==='light';
    await page.click('#previewToggle');
    assert.match(await page.innerText('#previewStatus'),/Redacted preview/);
    await page.check('#previewZoom');
    assert.equal(await page.locator('#previewCanvas').evaluate(c=>c.offsetWidth),1440);
    await checkScreen();
    await page.uncheck('#previewZoom');
    const single=checkPng ? await png(810) : null;
    if(checkPng) assert.deepEqual(await previewBytes(),single);
    await page.click('#previewToggle');
    assert.ok(await page.isHidden('#preview'));
    const singlePdf=checkPng ? await pdf([810]) : null;
    const singleZip=checkPng ? await zip([['fbclid-redacted.png',single]]) : null;
    const pending=page.waitForEvent('download');
    await page.click('#save');
    const download=await pending;
    const data=fs.readFileSync(await download.path(),'utf8');
    assert.ok(JSON.parse(data).redacted && !data.includes(sample.split('=')[1]));
    await page.setInputFiles('#file',{name:'urls.csv',mimeType:'text/csv',
      buffer:Buffer.from('url,note\n'+sample+',one\nbad,two')});
    await page.waitForSelector('#out > details:nth-of-type(2)');
    assert.equal(await page.locator('#out > details').count(),2);
    await page.click('#out > details:first-of-type summary');
    await page.waitForSelector('#out section');
    await page.selectOption('#language','ru');
    assert.equal(await page.getAttribute('html','lang'),'ru');
    assert.equal(await page.innerText('h1'),'Разбор FBCLID');
    assert.match(await page.innerText('#guide'),/Пакетный разбор и экспорт/);
    assert.match(await page.innerText('#history + h3 + p'),/[А-Яа-я]/);
    assert.match(await page.innerText('#olderReleases summary'),/Показать предыдущие версии/);
    await page.waitForSelector('#out section');
    await checkScreen();
    assert.match(await page.innerText('#out'),/Число полей: 3/);
    assert.equal(await page.innerText('#png'),'Скачать обезличенный PNG');
    if(checkPng) await png(656);
    await page.locator('#out > details:nth-of-type(2) summary').click();
    await page.waitForSelector('#out .warn');
    await checkScreen();
    assert.match(await page.innerText('#out'),/Ошибка входных данных/);
    page.once('dialog', dialog=>dialog.accept());
    await page.uncheck('#screenMode');
    assert.ok((await page.inputValue('#url')).includes(sample));
    await page.waitForSelector('#out table');
    assert.match(await page.innerText('#out'),/Предполагаемое время клика/);
    assert.match(await page.getAttribute('#manual','href'),/README.ru.md$/);
    assert.match(await page.innerText('#theme'),/Светлая|Тёмная/);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    for(const ext of ['csv','md']){
      await page.selectOption('#format',ext);
      const ready=page.waitForEvent('download');
      await page.click('#save');
      const file=await ready;
      assert.equal(file.suggestedFilename(),'fbclid-result.'+ext);
      const table=fs.readFileSync(await file.path(),'utf8');
      assert.ok(table.includes('Facebook') && table.includes('error'));
      assert.ok(!table.includes(sample.split('=')[1]));
    }
    await page.selectOption('#layout','custom');
    assert.equal(await page.locator('#choices input:enabled').count(),5);
    assert.equal(await page.locator('#choices input:disabled').count(),13);
    const orderRow=(id,key)=>page.locator('#'+id+' > .ordered').filter({has:page.locator('input[value="'+key+'"]')});
    const formatInput=orderRow('choices','format').locator('input');
    await formatInput.focus();
    await page.keyboard.press('Alt+ArrowUp');
    assert.ok(await orderRow('choices','format').locator('[data-move=up]').isDisabled());
    assert.ok(await formatInput.evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Alt+End');
    assert.ok(await orderRow('choices','format').locator('[data-move=down]').isDisabled());
    assert.ok(await formatInput.evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Alt+Home');
    assert.ok(await orderRow('choices','format').locator('[data-move=up]').isDisabled());
    await page.keyboard.press('Alt+ArrowDown');
    assert.ok(await orderRow('choices','platform').locator('[data-move=up]').isDisabled());
    if(scale===100) {
      const source=orderRow('choices','format').locator('.dragHandle');
      await source.evaluate(el=>el.scrollIntoView({block:'center'}));
      await source.dragTo(orderRow('choices','platform').locator('.dragHandle'));
      assert.ok(await orderRow('choices','format').locator('[data-move=up]').isDisabled());
      assert.equal(await page.innerText('#undoOrder-fields'),'Отменить');
      await page.click('#undoOrder-fields');
      assert.ok(await orderRow('choices','platform').locator('[data-move=up]').isDisabled());
      await page.click('#redoOrder-fields');
      assert.equal(await page.innerText('#resetOrder-fields'),'Сбросить порядок');
      await page.click('#resetOrder-fields');
      assert.ok(await page.isDisabled('#resetOrder-fields'));
      assert.ok(await orderRow('choices','platform').locator('[data-move=up]').isDisabled());
    }
    await page.click('#noColumns');
    assert.ok(await page.isDisabled('#save') && await page.isDisabled('#copy'));
    await page.keyboard.press('Control+z');
    assert.equal(await page.locator('#choices input:checked').count(),5);
    await page.keyboard.press('Control+Shift+z');
    assert.equal(await page.locator('#choices input:checked').count(),0);
    await page.check('#choices input[value=platform]');
    await page.click('#undoOrder-fields');
    assert.ok(await page.isDisabled('#save'));
    await page.click('#redoOrder-fields');
    assert.ok(await page.isEnabled('#save'));
    assert.match(await page.innerText('#columns'),/Платформа/);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.uncheck('#redact');
    await page.check('#choices input[value=token]');
    await page.check('#redact');
    assert.ok(!await page.isChecked('#choices input[value=token]'));
    assert.ok(await page.isDisabled('#choices input[value=token]'));
    for(const ext of ['json','csv','md']) {
      await page.selectOption('#format',ext);
      const ready=page.waitForEvent('download');
      await page.click('#save');
      const file=await ready;
      const text=fs.readFileSync(await file.path(),'utf8');
      assert.ok(!text.replace(/&#(\d+);/g,(_,n)=>String.fromCharCode(n)).includes(sample.split('=')[1]) && !text.includes('field_count'));
      assert.ok(text.includes('Facebook'));
      if(ext==='json') {
        const rows=JSON.parse(text);
        assert.equal(rows.length,2);
        assert.equal(rows[0].version,version);
        assert.equal(rows[1].error,'Invalid input');
      }
    }
    await page.selectOption('#language','en');
    assert.equal(await page.innerText('h1'),'FBCLID Decoder');
    assert.match(await page.innerText('#columns'),/Platform/);
    assert.equal(await page.locator('#choices input:checked').count(),1);
    assert.match(await page.getAttribute('#manual','href'),/README.md$/);
    await page.waitForSelector('#out section');
    assert.match(await page.innerText('#out'),/Estimated click time/);
    if(checkPng) {
      await page.uncheck('#redact');
      await page.click('#allColumns');
      const checkedOrder=()=>page.locator('#choices input:checked').evaluateAll(items=>items.map(i=>i.value));
      const original=await checkedOrder();
      assert.equal(await page.inputValue('#choices .pageStep'),'5');
      await page.selectOption('#choices .pageStep','3');
      assert.equal(await page.inputValue('#reportChoices .pageStep'),'5');
      assert.equal(await page.inputValue('#zipChoices .pageStep'),'5');
      await formatInput.focus();
      await page.keyboard.press('Alt+PageDown');
      assert.equal((await checkedOrder()).indexOf('format'),original.indexOf('format')+3);
      assert.ok(await formatInput.evaluate(el=>el===document.activeElement));
      await page.keyboard.press('Alt+PageUp');
      assert.deepEqual(await checkedOrder(),original);
      await page.check('#redact');
      await page.selectOption('#source','txt');
      const replacement=sample.replace('example.com','other.example').replace('UYB','UAB');
      assert.notEqual(sample.split('=')[1],replacement.split('=')[1]);
      await page.fill('#url',replacement);
      await page.click('#decode');
      await page.click('#previewToggle');
      assert.deepEqual(await previewBytes(),single);
      // Keep the two bursts of automated downloads outside the same second.
      await new Promise(resolve=>setTimeout(resolve,1100));
      assert.deepEqual(await png(810),single);
      assert.deepEqual(await pdf([810]),singlePdf);
      assert.deepEqual(await zip([['fbclid-redacted.png',single]]),singleZip);
      await page.click('#reportFields summary');
      await page.selectOption('#reportChoices .pageStep','2');
      await orderRow('reportChoices','platform').locator('input').focus();
      await page.keyboard.press('Alt+PageDown');
      assert.equal(await page.locator('#reportChoices input:checked').nth(2).inputValue(),'platform');
      await page.keyboard.press('Alt+PageUp');
      assert.equal(await page.inputValue('#choices .pageStep'),'3');
      await orderRow('reportChoices','format').locator('[data-move=up]').click();
      assert.notDeepEqual(await previewBytes(),single);
      await page.click('#undoOrder-reportFields');
      assert.deepEqual(await previewBytes(),single);
      await page.click('#redoOrder-reportFields');
      assert.notDeepEqual(await previewBytes(),single);
      assert.equal(await page.innerText('#resetOrder-reportFields'),'Reset order');
      await page.click('#resetOrder-reportFields');
      assert.deepEqual(await previewBytes(),single);
      await page.click('#noReport');
      assert.equal(await page.locator('#previewCanvas').evaluate(c=>c.width),0);
      for(const id of ['png','zip','pdf']) assert.ok(await page.isDisabled('#'+id));
      assert.ok(await page.isEnabled('#save'));
      await page.click('#undoOrder-reportFields');
      assert.deepEqual(await previewBytes(),single);
      await page.click('#redoOrder-reportFields');
      assert.equal(await page.locator('#previewCanvas').evaluate(c=>c.width),0);
      await page.check('#reportChoices input[value=format]');
      assert.equal(await page.locator('#reportChoices input:checked').count(),1);
      assert.notDeepEqual(await previewBytes(),single);
      await page.fill('#url',Array(41).fill(sample).concat('invalid').join('\n'));
      await page.click('#decode');
      assert.ok(await page.isHidden('#preview'));
      await page.click('#previewToggle');
      assert.equal(await page.locator('#pngPage option').count(),3);
      assert.equal(await page.locator('#pageChoices input:checked').count(),3);
      await page.click('#filters summary');
      await page.selectOption('#filterResult','error');
      assert.equal(await page.innerText('#filterCount'),'Matches 1 / 42');
      await page.selectOption('#filterPlatform','Facebook');
      assert.ok(await page.isDisabled('#pdf') && await page.isHidden('#preview'));
      await page.selectOption('#filterResult','recognized');
      await page.selectOption('#filterFormat','modern');
      assert.equal(await page.innerText('#filterCount'),'Matches 41 / 42');
      assert.ok(await page.isVisible('#preview'));
      await page.click('#evenPages');
      assert.equal(await page.inputValue('#pageRanges'),'2');
      await page.click('#oddPages');
      assert.equal(await page.inputValue('#pageRanges'),'1, 3');
      await page.click('#noPages');
      assert.ok(await page.isDisabled('#zip') && await page.isDisabled('#pdf'));
      assert.ok(await page.isEnabled('#png'));
      await page.selectOption('#pngPage','2');
      await page.click('#currentPage');
      assert.equal(await page.locator('#pageChoices input:checked').count(),1);
      await page.check('#pageChoices input[value="1"]');
      assert.equal(await page.inputValue('#pageRanges'),'1, 3');
      await page.fill('#pageRanges','1–4');
      assert.match(await page.innerText('#rangeError'),/1 to 3/);
      assert.ok(await page.isDisabled('#pdf') && await page.isDisabled('#zip'));
      await page.fill('#pageRanges','2–3, 3');
      assert.ok(!await page.isChecked('#pageChoices input[value="1"]'));
      assert.ok(await page.isChecked('#pageChoices input[value="2"]'));
      await page.fill('#pageRanges','3, 1-1');
      await page.locator('#pageRanges').blur();
      await page.selectOption('#language','ru');
      assert.equal(await page.inputValue('#pngPage'),'2');
      assert.equal(await page.inputValue('#pageRanges'),'1, 3');
      assert.equal(await page.innerText('#filterCount'),'Совпадений 41 / 42');
      assert.equal(await page.innerText('#zip'),'Скачать ZIP (2 / 3)');
      assert.match(await page.innerText('#reportChoices'),/Формат токена/);
      assert.equal(await page.locator('#reportChoices input:checked').count(),1);
      const first='fbclid-redacted-1-of-3.png',last='fbclid-redacted-3-of-3.png';
      await page.selectOption('#pngPage','0');
      const firstPng=await png(2024,first);
      assert.deepEqual(await previewBytes(),firstPng);
      await page.selectOption('#pngPage','2');
      const lastPng=await png(580,last);
      assert.deepEqual(await previewBytes(),lastPng);
      assert.match(await page.innerText('#previewStatus'),/Страница 3 \/ 3/);
      assert.equal(await page.innerText('#pdf'),'Скачать PDF (2 / 3)');
      const reportPdf=await pdf([2024,580]);
      await page.click('#zipFormats summary');
      await page.click('#noZip');
      assert.ok(await page.isDisabled('#zip') && await page.isEnabled('#pdf'));
      await page.click('#allZip');
      await page.click('#undoOrder-zipFormats');
      assert.ok(await page.isDisabled('#zip'));
      await page.click('#redoOrder-zipFormats');
      assert.equal(await page.locator('#zipChoices input:checked').count(),5);
      await orderRow('zipChoices','csv').locator('[data-move=up]').click();
      assert.match(await page.textContent('#zipTypes'),/^CSV, JSON/);
      await page.click('#resetOrder-zipFormats');
      await page.click('#undoOrder-zipFormats');
      assert.match(await page.textContent('#zipTypes'),/^CSV, JSON/);
      await page.click('#redoOrder-zipFormats');
      await zip([['fbclid-redacted.pdf',reportPdf],[first,firstPng],[last,lastPng]],true);
      assert.equal(await page.inputValue('#pngPage'),'2');
      await page.click('#profiles summary');
      await page.selectOption('#format','md');
      const profileReady=page.waitForEvent('download');
      await page.click('#saveProfile');
      const profile=await profileReady;
      assert.equal(profile.suggestedFilename(),'fbclid-export-profile.json');
      const buffer=fs.readFileSync(await profile.path());
      assert.doesNotMatch(buffer.toString(),/https|IwY2|invalid|pageRanges/);
      await page.click('#resetFilters');
      await page.click('#noZip');
      await page.click('#allReport');
      await page.selectOption('#format','csv');
      await page.setInputFiles('#profileFile',{name:'profile.json',mimeType:'application/json',buffer});
      await page.waitForSelector('#profileStatus:not(:empty)');
      assert.match(await page.innerText('#profileStatus'),/Профиль применён/);
      assert.ok(await page.isChecked('#redact'));
      assert.equal(await page.inputValue('#format'),'md');
      assert.equal(await page.locator('#zipChoices input:checked').count(),5);
      assert.equal(await page.locator('#reportChoices input:checked').count(),1);
      assert.equal(await page.innerText('#filterCount'),'Совпадений 41 / 42');
      assert.equal(await page.inputValue('#pageRanges'),'1–3');
      await page.selectOption('#language','en');
    }
    await page.selectOption('#format','json');
    await page.click('#clear');
    assert.ok(await page.isDisabled('#png'));
    assert.ok(await page.isDisabled('#zip'));
    assert.ok(await page.isDisabled('#pdf'));
    await page.fill('#url','invalid');
    await page.click('#decode');
    assert.ok(await page.isDisabled('#save'));
    await page.click('#clear');
    assert.equal(await page.inputValue('#url'),'');
  }
  assert.equal(page.url(),initial);
  assert.deepEqual(requests.filter(u=>!u.startsWith('blob:')),[]);
  const stepKey='fbclid-decoder:page-step:v3:export:fields';
  const reportStepKey='fbclid-decoder:page-step:v3:export:reportFields';
  const zipStepKey='fbclid-decoder:page-step:v3:export:zipFormats';
  const mergeZipKey='fbclid-decoder:page-step:v3:merge:zipFormats';
  const storedKeys=()=>page.evaluate(()=>Object.keys(localStorage).concat(Object.keys(sessionStorage)));
  const customStep=width===1280 && scale===100;
  assert.deepEqual((await storedKeys()).sort(),customStep?[stepKey,reportStepKey]:[]);
  await page.locator('#profiles').evaluate(el=>el.open=true);
  await page.selectOption('#format','csv');
  await page.click('#example');
  await page.fill('#profileName','Сводка');
  await page.click('#saveLocal');
  assert.equal(await page.locator('#profileList option:checked').textContent(),'Сводка');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  const saved=await page.evaluate(()=>localStorage.getItem('fbclid-decoder:profiles:v1'));
  assert.equal(JSON.parse(saved)[0].profile.format,'csv');
  assert.doesNotMatch(saved,/example.com|IwY2|https:|2024/);
  await page.fill('#profileName','Summary');
  await page.click('#renameLocal');
  await page.click('#chooseExport');
  assert.ok(await page.isHidden('#conflictLabel'));
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  const backupReady=page.waitForEvent('download');
  await page.click('#finishTransfer');
  const backup=await backupReady;
  assert.equal(backup.suggestedFilename(),'fbclid-profiles.json');
  const collection=fs.readFileSync(await backup.path());
  assert.deepEqual(JSON.parse(collection),{schema:'fbclid-profiles/v1',
    profiles:[{name:'Summary',profile:JSON.parse(saved)[0].profile}]});
  assert.deepEqual(requests.filter(u=>!u.startsWith('blob:')),[]);
  await ctx.setOffline(false);
  await page.reload();
  assert.equal(await page.inputValue('#choices .pageStep'),customStep?'3':'5');
  assert.equal(await page.inputValue('#reportChoices .pageStep'),customStep?'2':'5');
  assert.equal(await page.inputValue('#zipChoices .pageStep'),'5');
  await page.click('#clear');
  await page.locator('#profiles').evaluate(el=>el.open=true);
  await page.selectOption('#profileList',{label:'Summary'});
  assert.equal(await page.inputValue('#format'),'json');
  await page.click('#applyLocal');
  assert.equal(await page.inputValue('#format'),'csv');
  await page.selectOption('#language','ru');
  assert.equal(await page.innerText('#deleteLocal'),'Удалить');
  page.once('dialog',dialog=>dialog.dismiss());
  await page.click('#deleteLocal');
  assert.equal(await page.locator('#profileList option').count(),2);
  page.once('dialog',dialog=>dialog.accept());
  await page.click('#deleteLocal');
  assert.ok(await page.isDisabled('#applyLocal'));
  assert.ok(await page.isDisabled('#exportProfiles'));
  await page.selectOption('#format','md');
  await page.setInputFiles('#profilesFile',{name:'profiles.json',mimeType:'application/json',buffer:collection});
  await page.waitForSelector('#finishTransfer:enabled');
  assert.ok(await page.isDisabled('#exportProfiles'));
  await page.click('#noTransfer');
  assert.ok(await page.isDisabled('#finishTransfer'));
  await page.check('#transferChoices input');
  await page.selectOption('#conflictPolicy','rename');
  await page.click('#finishTransfer');
  await page.waitForSelector('#exportProfiles:enabled');
  assert.match(await page.innerText('#profileStatus'),/импортированы/);
  assert.equal(await page.inputValue('#format'),'md');
  await page.selectOption('#profileList',{label:'Summary'});
  await page.click('#applyLocal');
  assert.equal(await page.inputValue('#format'),'csv');
  const changed=JSON.parse(collection);
  changed.profiles[0].profile.format='md';
  changed.profiles[0].profile.zipFormats=['pdf','png'];
  await page.setInputFiles('#profilesFile',{name:'changed.json',mimeType:'application/json',
    buffer:Buffer.from(JSON.stringify(changed))});
  await page.click('#transferChoices summary');
  assert.match(await page.innerText('#transferChoices'),/CSV → Markdown/);
  await page.selectOption('#transferChoices select','skip');
  await page.selectOption('#language','en');
  assert.equal(await page.inputValue('#transferChoices select'),'skip');
  assert.match(await page.innerText('#transferChoices'),/Saved → incoming/);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await page.click('#finishTransfer');
  assert.match(await page.innerText('#profileStatus'),/skipped/);
  await page.selectOption('#transferChoices .comparison > select','merge');
  await page.selectOption('#transferChoices [data-setting="format"]','incoming');
  await page.selectOption('#transferChoices [data-setting="zipFormats"]','custom');
  const pdfItem='#transferChoices .mergeItems input[value="pdf"]';
  await page.check(pdfItem);
  await page.keyboard.press('Meta+z');
  assert.ok(!await page.isChecked(pdfItem));
  await page.keyboard.press('Meta+Shift+z');
  assert.ok(await page.isChecked(pdfItem));
  const pdfRow=page.locator('#transferChoices .mergeItems > div').filter({has:page.locator('input[value="pdf"]')});
  if(scale===100) {
    const pngRow=page.locator('#transferChoices .mergeItems > div').filter({has:page.locator('input[value="png"]')});
    await pdfRow.locator('.dragHandle').evaluate(el=>el.scrollIntoView({block:'center'}));
    await pdfRow.locator('.dragHandle').dragTo(pngRow.locator('.dragHandle'));
    assert.ok(await pdfRow.locator('[data-move="up"]').isDisabled());
    await pdfRow.locator('[data-move="down"]').click();
  }
  const mergeStep='#transferChoices .mergeItems:not([hidden]) .pageStep';
  assert.equal(await page.inputValue(mergeStep),'5');
  await page.selectOption(mergeStep,'1');
  assert.equal(await page.inputValue('#choices .pageStep'),customStep?'3':'5');
  assert.equal(await page.inputValue('#reportChoices .pageStep'),customStep?'2':'5');
  assert.equal(await page.inputValue('#zipChoices .pageStep'),'5');
  await page.focus(pdfItem);
  await page.keyboard.press('Alt+PageUp');
  assert.ok(await pdfRow.locator('[data-move="up"]').isDisabled());
  await page.keyboard.press('Alt+PageDown');
  assert.ok(await pdfRow.locator('[data-move="down"]').isDisabled());
  assert.ok(await page.locator(pdfItem).evaluate(el=>el===document.activeElement));
  await page.keyboard.press('Alt+Home');
  assert.ok(await pdfRow.locator('[data-move="up"]').isDisabled());
  await page.keyboard.press('Alt+End');
  assert.ok(await pdfRow.locator('[data-move="down"]').isDisabled());
  await page.keyboard.press('Alt+ArrowUp');
  assert.ok(await page.locator(pdfItem).evaluate(el=>el===document.activeElement));
  await page.selectOption('#language','ru');
  assert.equal(await page.inputValue(mergeStep),'1');
  assert.match(await page.innerText('#transferChoices'),/Шаг Alt\+PageUp/);
  assert.equal(await page.inputValue('#transferChoices [data-setting="format"]'),'incoming');
  assert.ok(await page.isChecked(pdfItem));
  await page.click('#transferChoices [data-undo-order="zipFormats"]');
  assert.ok(await pdfRow.locator('[data-move="down"]').isDisabled());
  await page.click('#transferChoices [data-redo-order="zipFormats"]');
  assert.ok(await pdfRow.locator('[data-move="up"]').isDisabled());
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  page.once('dialog',dialog=>dialog.accept());
  await page.click('#finishTransfer');
  await page.selectOption('#profileList',{label:'Summary'});
  await page.click('#applyLocal');
  assert.equal(await page.inputValue('#format'),'md');
  assert.equal(await page.textContent('#zipTypes'),'PDF, PNG');
  page.once('dialog',dialog=>dialog.accept());
  await page.click('#deleteLocal');
  assert.deepEqual((await storedKeys()).sort(),customStep?[stepKey,reportStepKey,mergeZipKey]:[mergeZipKey]);
  await page.reload();
  assert.equal(await page.inputValue('#choices .pageStep'),customStep?'3':'5');
  assert.equal(await page.inputValue('#reportChoices .pageStep'),customStep?'2':'5');
  assert.equal(await page.inputValue('#zipChoices .pageStep'),'5');
  await page.click('#example');
  await page.locator('#zipFormats').evaluate(el=>el.open=true);
  await page.click('#allZip');
  await page.selectOption('#zipChoices .pageStep','4');
  assert.equal(await page.evaluate(key=>localStorage.getItem(key),zipStepKey),'4');
  await page.selectOption('#zipChoices .pageStep','5');
  assert.deepEqual((await storedKeys()).sort(),customStep?[stepKey,reportStepKey,mergeZipKey]:[mergeZipKey]);
  if(customStep) {
    await page.selectOption('#layout','custom');
    await page.click('#allColumns');
    await page.selectOption('#choices .pageStep','5');
    assert.deepEqual((await storedKeys()).sort(),[reportStepKey,mergeZipKey]);
    await page.check('#redact');
    await page.locator('#reportFields').evaluate(el=>el.open=true);
    await page.selectOption('#reportChoices .pageStep','5');
  }
  assert.deepEqual(await storedKeys(),[mergeZipKey]);
  assert.equal(await page.evaluate(key=>localStorage.getItem(key),mergeZipKey),'1');
  await page.click('#stepSettings summary');
  const panelSteps=page.locator('#stepSettings select');
  assert.equal(await panelSteps.count(),6);
  assert.equal(await page.inputValue('#mergeSteps [data-step-group="merge-zipFormats"]'),'1');
  for(let i=0;i<6;i++) await panelSteps.nth(i).selectOption(String(i+6));
  assert.equal(await page.inputValue('#choices .pageStep'),'6');
  assert.equal(await page.inputValue('#reportChoices .pageStep'),'7');
  assert.equal(await page.inputValue('#zipChoices .pageStep'),'8');
  assert.equal((await storedKeys()).length,6);
  await page.selectOption('#language','ru');
  assert.equal(await page.innerText('#mergeSteps legend'),'Объединение профилей');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await page.click('#resetSteps');
  assert.ok(await page.isDisabled('#resetSteps'));
  assert.match(await page.innerText('#stepStatus'),/сброшены/);
  assert.deepEqual(await storedKeys(),[]);
  assert.ok(await page.locator('select.pageStep').evaluateAll(nodes=>nodes.every(n=>n.value==='5')));
  await page.selectOption('#language','en');
  assert.match(await page.innerText('#stepStatus'),/All six/);
  assert.deepEqual(errors,[]);
  await ctx.close();
}

(async()=>{
  const live=process.argv[2];
  if(!live) await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const url=live || 'http://127.0.0.1:'+server.address().port+prefix;
  const browser=await chromium.launch({executablePath:process.env.CHROME_BIN});
  try{
    for(const width of [360,1280]) for(const scale of [100,200]){
      console.log({width,scale});
      await test(browser,url,width,scale);
    }
  } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>server.close());
