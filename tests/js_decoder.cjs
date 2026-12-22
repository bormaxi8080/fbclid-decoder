// Exercise the HTML file's actual parser, without a browser or DOM emulation.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname, '..', 'fbclid_decoder_en.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const boundary = script.indexOf('const $=');
if (boundary < 0) throw new Error('Cannot locate the parser/UI boundary');
const context = vm.createContext({ URL, atob });
vm.runInContext(script.slice(0, boundary), context);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = cases.map(({ kind, value }) => {
  if (kind === 'knowledge') return vm.runInContext('KNOWLEDGE', context);
  context.input = value;
  if (kind === 'context') return vm.runInContext(
    'contextReport(extractContext(input.rows),input.platform?item=>item.platform?.toLowerCase()===input.platform:null,input.safe,input.version)',context);
  if (kind === 'anomalies') return vm.runInContext(
    'anomalyReport(input.report,input.analyzed,input.collected,input.safe,input.version)',context);
  if (kind === 'correlate') return vm.runInContext(
    'correlate({records:input.urls.map((url,i)=>({row:i+1,...decodeUrl(url)}))},input.safe,input.version)',context);
  if (kind === 'unknown') return vm.runInContext(
    'compareRemainders({records:input.urls.map((url,i)=>({row:i+1,...decodeUrl(url)}))},input.safe,input.version)',context);
  if (kind === 'confidence') return vm.runInContext('assessConfidence(decodeUrl(input).results[0])', context);
  if (kind === 'codes') return vm.runInContext('diagnosticCodes(decodeUrl(input).results[0])', context);
  try {
    if (kind === 'timeline') return vm.runInContext(
      'timeline(decodeToken(input.token),input.analyzed,timeOptions(input.collected,input.zone))',context);
    return vm.runInContext(kind === 'redact' ? 'redact(decodeUrl(input))' : kind === 'url' ? 'decodeUrl(input)' : 'decodeToken(input)', context);
  } catch (error) {
    return { error: error.message };
  }
});
process.stdout.write(JSON.stringify(results));
