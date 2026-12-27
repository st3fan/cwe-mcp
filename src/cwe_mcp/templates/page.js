const byId = (id) => document.getElementById(id);
const field = byId('description');
const limit = Number(field.dataset.limit);
const size = () => new TextEncoder().encode(field.value).length;
const example = 'A file download endpoint joins a user-supplied filename to the reports directory. Relative paths can escape that directory and expose files the user should not be able to read.';

function update() {
  const bytes = size();
  byId('count').textContent = `${bytes.toLocaleString()} / ${limit.toLocaleString()} bytes`;
  byId('count').classList.toggle('error', bytes > limit);
  byId('clear').textContent = field.value ? 'Clear' : 'Use example';
  byId('error').textContent = '';
  field.removeAttribute('aria-invalid');
}

function edit(clear) {
  if (clear) field.value = '';
  byId('summary').textContent = '';
  byId('matches').replaceChildren();
  byId('outcome').hidden = true;
  byId('report').hidden = false;
  update();
  field.focus();
}

field.oninput = update;
byId('clear').onclick = () => {
  field.value = field.value ? '' : example;
  update();
  field.focus();
};
byId('edit').onclick = () => edit(false);
byId('again').onclick = () => edit(true);

byId('report').onsubmit = async (event) => {
  event.preventDefault();
  if (field.readOnly) return;
  const error = byId('error');
  if (!field.value.trim() || size() > limit) {
    error.textContent = size() > limit ? 'Shorten your description to fit the byte limit.' : 'Enter a description or use the example.';
    field.setAttribute('aria-invalid', 'true');
    field.focus();
    return;
  }
  error.textContent = '';
  field.readOnly = byId('submit').disabled = byId('clear').disabled = true;
  byId('status').textContent = 'Classifying…';
  try {
    // Fetch keeps the report out of navigation history and prevents repost on reload.
    const response = await fetch('/', {
      method: 'POST', mode: 'same-origin', redirect: 'error',
      body: new URLSearchParams({description: field.value}), referrerPolicy: 'origin',
    });
    if (response.status === 429) {
      const minutes = Math.ceil(Number(response.headers.get('Retry-After')) / 60);
      error.textContent = `Rate limit reached. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`;
    } else if (response.status === 503) {
      error.textContent = 'The classifier is busy. Try again shortly.';
    } else if (response.status === 400 || response.status === 413) {
      error.textContent = 'Check the length and content of your description.';
    } else if (response.ok && response.headers.get('Content-Type')?.startsWith('text/html')) {
      // Only the server-rendered, autoescaped result fragment is HTML.
      byId('matches').innerHTML = await response.text();
      byId('summary').textContent = field.value;
      byId('report').hidden = true;
      byId('outcome').hidden = false;
      byId('matches').focus();
    } else {
      error.textContent = 'The service could not classify this report. Try again later.';
    }
  } catch {
    error.textContent = 'Connection lost. Check your connection before submitting again.';
  } finally {
    field.readOnly = byId('submit').disabled = byId('clear').disabled = false;
    byId('status').textContent = 'Classify vulnerability';
    if (error.textContent) field.focus();
  }
};
window.addEventListener('pagehide', () => edit(true));
update();
byId('submit').disabled = false;
