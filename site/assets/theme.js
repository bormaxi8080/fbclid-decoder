const theme = document.getElementById('theme');
function setTheme(dark) {
  document.body.dataset.theme = dark ? 'dark' : 'light';
  theme.setAttribute('aria-pressed', String(dark));
  theme.textContent = dark ? 'Light' : 'Dark';
}
setTheme(matchMedia('(prefers-color-scheme: dark)').matches);
theme.onclick = () => setTheme(document.body.dataset.theme !== 'dark');
