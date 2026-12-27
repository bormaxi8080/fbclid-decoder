const theme = document.getElementById('theme');
function updateThemeLabel() {
  const dark = document.body.dataset.theme === 'dark';
  const ru = document.documentElement.lang === 'ru';
  theme.setAttribute('aria-pressed', String(dark));
  theme.setAttribute('aria-label', ru ? 'Тёмная тема' : 'Dark theme');
  theme.textContent = ru ? (dark ? 'Светлая' : 'Тёмная') : (dark ? 'Light' : 'Dark');
}
function setTheme(dark) {
  document.body.dataset.theme = dark ? 'dark' : 'light';
  updateThemeLabel();
}
setTheme(matchMedia('(prefers-color-scheme: dark)').matches);
theme.onclick = () => setTheme(document.body.dataset.theme !== 'dark');

// Keep external scripts out of the decoder's document and storage.
if (location.origin === 'https://fbclid.osintech.dev') {
  const frame = document.createElement('iframe');
  frame.sandbox = 'allow-scripts allow-same-origin';
  frame.referrerPolicy = 'no-referrer';
  frame.title = 'Cloudflare Web Analytics';
  frame.hidden = true;
  frame.src = 'https://osintech.dev/fbclid-metrics.html';
  document.body.append(frame);
}
