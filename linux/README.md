# HyprCircuit for Linux (native)

Нативный Linux-клиент: GTK4 + WebKitGTK 6.0, backend на Python.
Без Electron и без встроенного Chromium.

## Зависимости

Ubuntu 24.04+ / 26.04:

```
sudo apt install python3 python3-gi gir1.2-gtk-4.0 \
    gir1.2-webkit-6.0 libwebkitgtk-6.0-4 xdg-utils
```

## Сборка

```
bash linux/fetch-runtime.sh
bash linux/build-deb.sh
```

Результат в `dist/`:

- `hyprcircuit_3.1.0_amd64.deb`
- `hyprcircuit-3.1.0-linux-x64.tar.gz`

## Запуск из исходников

```
bash linux/fetch-runtime.sh
python3 linux/hyprcircuit.py
```

Для TUN нужен root; приложение умеет перезапускаться через `pkexec`.
