const KNOWN = new Map([
  ['HyprCircuit-Xray-v2.4.0.apk', '0a54aaa6a697326d2081e244998e53210b15fd6e2af1b3c197964f1d9dbbbbb6'],
  ['HyprCircuit-Xray-v2.3.0.apk', 'a961abb9f19a5bf8a2654033c30e16c2cf18dc6ef8524241bdaeae68590ffa1a'],
  ['HyprCircuit-Xray-v2.2.2.apk', 'c70150d5b6534f120bada7f46d2d55437439befb9240c991fb30e0cc3dcb573b'],
  ['HyprCircuit-Portable-2.6.1.zip', '1238861790a6c70c14a1dbad012808e30d9265458335efe04e047c9d6ab54852'],
  ['HyprCircuit-2.6.1-arm64.dmg', '4285b2527a8b4257edf1f8b9989cf8dc993eb0c69f4b8a1dd816c47eb01b57b1'],
  ['HyprCircuit-2.6.1-x64.dmg', '3a7c3c22fef6b629fb06ba2d272cb4a82ae07f2c93700ba4d68c8bae41e96213'],
  ['HyprCircuit-Portable-2.6.0.zip', '7cc3e275a04beeae65609f1ed402cf304525b037c7c13aa8d10fbbddb89ec0a7'],
]);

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

for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const code = document.getElementById(button.dataset.copy);
    if (!code) return;
    const ok = await copyText(code.textContent.trim());
    const previous = button.textContent;
    button.textContent = ok ? 'Скопировано' : 'Не вышло';
    setTimeout(() => { button.textContent = previous; }, 1600);
  });
}

function hex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

const input = document.getElementById('verify-file');
const result = document.getElementById('verify-result');

if (input && result && window.crypto && window.crypto.subtle) {
  input.addEventListener('change', async () => {
    const file = input.files && input.files[0];
    if (!file) return;
    result.className = 'verify-result';
    result.textContent = 'Считаю SHA-256…';
    try {
      const digest = hex(await window.crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
      const match = [...KNOWN.entries()].find(([, hash]) => hash === digest);
      if (match) {
        result.classList.add('ok');
        result.textContent = `Совпадает: ${match[0]}`;
      } else {
        result.classList.add('bad');
        result.textContent = 'Хеш не совпадает с эталоном. Не запускай этот файл.';
      }
      const line = document.createElement('code');
      line.textContent = digest;
      result.appendChild(line);
    } catch (_) {
      result.classList.add('bad');
      result.textContent = 'Не удалось прочитать файл.';
    }
  });
}
