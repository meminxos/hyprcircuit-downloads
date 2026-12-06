const buttons = document.querySelectorAll('[data-copy]');

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    area.remove();
    return ok;
  }
}

for (const button of buttons) {
  button.addEventListener('click', async () => {
    const code = document.getElementById(button.dataset.copy);
    if (!code) return;
    const ok = await copyText(code.textContent.trim());
    const previous = button.textContent;
    button.textContent = ok ? 'Скопировано' : 'Не вышло';
    setTimeout(() => {
      button.textContent = previous;
    }, 1500);
  });
}
