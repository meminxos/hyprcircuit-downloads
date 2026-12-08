# HyprCircuit для macOS

Нативный клиент: Swift + AppKit + WKWebView, без Electron.

## Почему нет тумблера в System Settings

Неподписанное macOS-приложение не может создать системную VPN-конфигурацию
через NetworkExtension. macOS проверяет одновременно:

- подпись Apple;
- provisioning profile;
- restricted entitlement (`com.apple.developer.networking.networkextension`);
- Team ID.

Без этого `saveToPreferences` возвращает `NEVPNErrorDomain Code=5`
(permission denied), а ad-hoc подпись с entitlement приводит к SIGKILL.

Поэтому в этой сборке:

- **TUN-режим** — рабочий туннель через Xray, но без записи в
  System Settings → VPN и без системного тумблера. Требует прав
  администратора (запрос macOS).
- **Прокси-режим** — системный прокси macOS, без VPN-записи.

## Что нужно для системного тумблера

Нужен платный Apple Developer Program и подписанная версия с
Network Extension:

1. Зарегистрировать App ID.
2. Включить capability Network Extensions.
3. Создать provisioning profile (Developer ID или App Store).
4. Добавить entitlement:
   ```xml
   <key>com.apple.developer.networking.networkextension</key>
   <array>
       <string>packet-tunnel-provider-systemextension</string>
   </array>
   ```
5. Реализовать `NEPacketTunnelProvider` / системное расширение.
6. Подписать extension, затем приложение; вложить
   `Contents/embedded.provisionprofile`.
7. Нотаризовать и застапить (`notarytool`, `stapler`).

Только после этого конфигурация появится в System Settings → VPN
с системным тумблером.

## Альтернатива без подписи приложения

Можно сгенерировать `.mobileconfig` с payload `com.apple.vpn.managed`
для нативного IKEv2 / L2TP / IPSec. Пользователь устанавливает профиль
вручную; появляется системный тумблер. Но это работает только с
нативным VPN-сервером, а не с Xray/кастомным протоколом.

## Сборка

```
bash build-app.sh          # текущая архитектура
bash build-app.sh arm64    # кросс-сборка
```

CI: `.github/workflows/macos.yml` (arm64) и `macos-cross.yml` (arm64 на Intel).
