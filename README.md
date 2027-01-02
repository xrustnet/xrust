# XRUST

Прокси-ядро на Rust, совместимое с Xray-core по JSON-конфигу и CLI.

Карта репозитория, сборка и тесты: [docs/MAP.md](docs/MAP.md).

## Оглавление

- [Гайды и примеры конфигураций](#гайды-и-примеры-конфигураций)
- [Что добавлено сверх Xray-core](#что-добавлено-сверх-xray-core)
  - [Производительность и оптимизации](#производительность-и-оптимизации)
  - [Отпечатки TLS / REALITY (`fingerprint`)](#отпечатки-tls--reality-fingerprint)
  - [Мультисертификатный TLS и выбор по SNI](#мультисертификатный-tls-и-выбор-по-sni)
  - [Усиление TLS и REALITY](#усиление-tls-и-reality)
  - [Требование постквантового ML-KEM-768 (`realitySettings.requireMlkem`)](#требование-постквантового-ml-kem-768-realitysettingsrequiremlkem)
  - [Active Probing Defense (`probeDefense`)](#active-probing-defense-probedefense)
  - [Клиентские группы (`proxyGroups`), подписки (`proxyProviders`) и Clash REST API](#клиентские-группы-proxygroups-подписки-proxyproviders-и-clash-rest-api)
  - [Desktop TUN и `autoRoute` (Linux / macOS / Windows)](#desktop-tun-и-autoroute-linux--macos--windows)
  - [Linux TPROXY и `autoRedirect` (nftables)](#linux-tproxy-и-autoredirect-nftables)
  - [Маршрутизация по процессам (`processName`, `packageName`, `uid` и `.srs`)](#маршрутизация-по-процессам-processname-packagename-uid-и-srs)
  - [VLESS Encryption (`mlkem768x25519plus`), `security: "none"`, Vision, Finalmask и PROXY protocol](#vless-encryption-mlkem768x25519plus-security-none-vision-finalmask-и-proxy-protocol)
  - [Диагностика и строгая проверка (`xrust doctor` и `xrust check --strict`)](#диагностика-и-строгая-проверка-xrust-doctor-и-xrust-check---strict)
  - [Совместимость с Xray-core v26.12.22 и v26.12.31](#совместимость-с-xray-core-v261222-и-v261231)
  - [Встроенный Torrent Blocker (`tblocker`, `local` и `global`)](#встроенный-torrent-blocker-tblocker-local-и-global)
  - [Ограничение скорости (`speedLimit`, `local` и `global` через Redis)](#ограничение-скорости-speedlimit-local-и-global-через-redis)
  - [Системная статистика и телеметрия](#системная-статистика-и-телеметрия)
  - [Логирование по инбаундам (`log.inbounds[]`)](#логирование-по-инбаундам-loginbounds)
- [Патч панели Remnawave](#патч-панели-remnawave)
- [Сборка](#сборка)
- [Запуск](#запуск)
- [Лицензия](#лицензия)

## Гайды и примеры конфигураций

Готовые copy-paste примеры конфигураций и инструкции по развёртыванию расширений XRUST вынесены в [`docs/guides/`](docs/guides/):

- [Протоколы и серверный ECH](docs/guides/protocols.md) — **AnyTLS**, **TUIC v5**, **ShadowTLS v3**, **NaiveProxy (H2/H3)**, **Mieru**, **ShadowQUIC**, серверный **ECH (`echServerKeys`)**.
- [Маршрутизация, TUN, TPROXY и клиентские группы](docs/guides/routing-and-network.md) — бинарные `.srs` rule-sets, маршрутизация по процессам (`processName`/`packageName`/`uid`), Linux `TPROXY`/`autoRedirect`, Desktop TUN `autoRoute`, подписки и `proxyGroups`, расширенные `sendThrough` и `mux`/`smux`.
- [API, Remnanode и веб-дашборды](docs/guides/api-and-remnanode.md) — переключение `api.type` (`"xray"` / `"clash"` / `"both"`), подключение **MetacubeXD / Yacd** и примеры `curl`-запросов.
- [Шейпер скорости, Torrent Blocker и `io_uring`](docs/guides/shaper-and-tblocker.md) — локальный и глобальный кластерный `speedLimit` через Redis (`shaper_sync`), `tblocker` (`local`/`global`), экспериментальный Linux `io_uring`.

## Что добавлено сверх Xray-core

### Производительность и оптимизации

- **Размер и память (`v49`):** статический Linux-бинарник **21.96 MiB** (−57% vs `v48`), старт **5.4 ms**, **Idle RSS 11.4 MiB** (−42% vs `v48`), **Peak RSS 13–20 MiB** против 49–162 MiB у Go Xray.
- **Data-plane и Linux offload:** кастомный WebSocket с AVX2/NEON XOR-маскированием (**+75%** 1-stream, **−56% CPU** vs `v48`), Vision **858 MB/s** 1-stream / **1294 MB/s** 4-stream (**−40% CPU**), kTLS, `splice(2)`, `io_uring` с `IORING_REGISTER_BUFFERS` и `IORING_OP_SEND_ZC`, UDP GSO/GRO offload и полная поддержка `customSockopt`. Подробные замеры: [бенчмарки xrust v49 vs v48 vs v36 и Go Xray](docs/BENCHMARKS.md).
- **Улучшения производительности и надёжности (`v50`):**
  - **Zero-split `CopyBidirectional`:** единый poll-цикл двунаправленного relay без `tokio::io::split` и блокировок `Arc<Mutex>`, снижающий аллокации и накладные расходы на переключение задач;
  - **Двойная буферизация `io_uring` `SEND_ZC`:** при `registered_buffers >= 2` на Linux 6.0+ чтение следующего блока перекрывается с DMA-отправкой `IORING_OP_SEND_ZC` (с автоматическим откатом на `WRITE_FIXED`/`WRITE` на старых ядрах);
  - **Пул `splice(2)`-пайпов до 1 MiB:** переиспользуемый пул pipe-буферов объёмом до 1 MiB (`F_SETPIPE_SZ`) с батчингом учёта трафика;
  - **UDP GSO/GRO батчинг:** укрупнение исходящих UDP-сегментов (`UDP_SEGMENT`) и приём GRO-пачек (`UDP_GRO`) в `udp_offload`, WireGuard и TPROXY;
  - **Однозадачный драйвер AnyTLS:** мультиплексирование потоков AnyTLS в едином драйвере без лишних фоновых задач на каждый поток;
  - **Полный hot-reload (`SIGHUP` / gRPC / file watch):** перечитывание без перезапуска процесса для всех инбаундов (`VLESS`, `Shadowsocks`, `Hysteria 2`, `WireGuard`, `TUN`, `TUIC v5`, `ShadowQUIC`, `AnyTLS`, `ShadowTLS`, `NaiveProxy`, `Mieru`, `dokodemo-door`), а также для `proxyGroups` (с сохранением текущего ручного выбора в `select`-группах), `autoRedirect` (атомарное обновление `nftables`) и `probeDefense`.
- **Active Probing Defense (`probeDefense`):** встроенная защита от активного зондирования и брутфорса (невалидные REALITY `shortId`, replay-атаки, перебор VLESS UUID, сканеры) — 64-шардовый sliding-window трекер с авто-баном, опциональным `tarpitMs`, webhook-уведомлением и метриками Prometheus.
- **Расширенная совместимость с Xray-core:** VLESS UUIDv5 (короткие ID 1–30 байт), REALITY `@abstract` unix-сокеты на Linux, условия маршрутизации `attrs` (HTTP-заголовки) и `localOS`.
- **Встроенные инструменты диагностики и бенчмарков:** `xrust bench` (loopback-бенчмарк `tcp`/`vless`/`ss2022` с выводом throughput, p50/p99 latency и RSS, включая `--json`), `xrust check --strict` (схемная проверка JSON-конфига) и `xrust doctor` (проверки конфига, контейнера, исходящего файрвола, REALITY `dest`/selfsteal, `proxyGroups`, `autoRoute`/`autoRedirect`, BBR, `ulimit -n`, kTLS, `io_uring` и MTU/PMTU).
- Протоколы **VMess** и **Trojan** не поддерживаются: это устаревшие протоколы, которые не нужны в современном ядре.

### Отпечатки TLS / REALITY (`fingerprint`)

По умолчанию для стандартных значений (`chrome`, `firefox`, `safari`, `ios`, `edge`, `random` или пустого поля) всегда используется **последний отпечаток указанного браузера**, снятый напрямую с актуальной версии этого браузера.

**Кастомные отпечатки (сделаны нами, используются по умолчанию):**

| `fingerprint` | Браузер | ML-KEM |
| --- | --- | --- |
| `chrome`, `android`, `xrust`, `""` | Chrome 156 | Да |
| `firefox` | Firefox 161 | Да |
| `safari`, `ios`, `hellosafari_26_3` | Safari 27.2 / iOS 18.7 | Да |
| `edge` | Chromium / Edge 156 | Да |
| `random`, `randomized`, `randomizednoalpn` | Случайный из 4 профилей выше | Да |

**Старые отпечатки из Xray (работают, только если указать их явно в панели):**

| `fingerprint` | Профиль | ML-KEM |
| --- | --- | --- |
| `xray_chrome`, `chrome133`, `hellochrome_133`, `chrome_133`, `chrome131`, `hellochrome_131`, `chrome155`, `hellochrome_155` | Chrome 133 | Да |
| `xray_firefox`, `firefox148`, `hellofirefox_148`, `firefox_148` | Firefox 148 | Да |
| `chrome120`, `hellochrome_120`, `chrome_120` | Chrome 120 | Нет |
| `firefox120`, `hellofirefox_120`, `firefox_120` | Firefox 120 | Нет |
| `safari16`, `hellosafari_16_0`, `safari_16_0`, `safari16_0`, `xray_safari` | Safari 16.0 | Нет |
| `ios14`, `helloios_14`, `ios_14`, `ios13`, `helloios_13`, `xray_ios` | iOS 14 | Нет |
| `edge85`, `helloedge_85`, `edge_85`, `edge106`, `helloedge_106`, `edge_106`, `xray_edge`, `360`, `360_11`, `hello360_11_0`, `xray_360`, `qq`, `qq11`, `helloqq_11_1`, `xray_qq` | Edge 85 / 106 / 360 / QQ | Нет |

### Мультисертификатный TLS и выбор по SNI

В `streamSettings.tlsSettings.certificates` поддерживается массив из нескольких сертификатов (для TCP/TLS, XHTTP, gRPC, WebSocket, QUIC / Hysteria 2):

- **Выбор сертификата по SNI:** ядро парсит DNS-имена (SAN, включая wildcard вида `*.example.com`) из всех переданных сертификатов и отдаёт клиенту сертификат, совпадающий с присланным SNI.
- **`rejectUnknownSni`:**
  - `true` — TLS-рукопожатие отклоняется, если клиент не прислал SNI или SNI не совпал ни с одним сертификатом;
  - `false` (по умолчанию) — если SNI не совпал, отдаётся первый сертификат из массива `certificates`.
- **Горячая перезагрузка (hot-reload):** все пары `certificateFile` + `keyFile`, у которых не выставлен `"oneTimeLoading": true`, отслеживаются на диске и автоматически перечитываются при обновлении сертификатов (например, Certbot / acme.sh) без перезапуска процесса и без обрыва активных соединений.

```json
{
  "inbounds": [
    {
      "tag": "vless-tls-multi",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "alice@example.com" }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "rejectUnknownSni": true,
          "enableSessionResumption": true,
          "certificates": [
            {
              "certificateFile": "/etc/ssl/example.com/fullchain.pem",
              "keyFile": "/etc/ssl/example.com/privkey.pem",
              "oneTimeLoading": false
            },
            {
              "certificateFile": "/etc/ssl/alt.example.net/fullchain.pem",
              "keyFile": "/etc/ssl/alt.example.net/privkey.pem",
              "oneTimeLoading": false
            }
          ]
        }
      }
    }
  ]
}
```

### Усиление TLS и REALITY

Ядро содержит набор защитных и мимикрирующих механизмов для TLS и REALITY:

- **TLS 1.3 `enableSessionResumption`:** при `true` сервер выдаёт **2 session ticket'а** (поведение как у nginx); при `false` (по умолчанию) тикеты и серверное хранилище сессий полностью отключены.
- **Порядок выбора шифров:** сервер уважает порядок шифронаборов клиента (`ignore_client_order = false`), как реальные веб-серверы (nginx), вместо навязывания одного жёстко заданного шифра.
- **Размер записей TLS и HTTP/2-мимикрия:** используются стандартные 16 КиБ TLS-записи; при не-h2 или простоях/пробах на HTTP/2-транспорте отправляется корректный `GOAWAY` с тайм-аутами простоя.
- **Точное сопоставление `fallback.name`:** при маршрутизации fallback-трафика выполняется точная проверка имени хоста (`fallback.name`) по SNI.
- **REALITY `ReplayCache` и `maxTimeDiff`:** встроенный кэш повторов (`ReplayCache`) отсекает повторно воспроизведённые `ClientHello`, а `maxTimeDiff` ограничивает допустимое расхождение времени клиента и сервера (в миллисекундах); невалидные клиенты прозрачно уходят на `dest`/`target`.
- **Пиннинг сертификатов:** для исходящих TLS/QUIC-соединений поддерживаются `pinnedPeerCertSha256` и `verifyPeerCertByName`.

```json
{
  "inbounds": [
    {
      "tag": "vless-reality-hardened",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "11111111-1111-1111-1111-111111111111",
            "flow": "xtls-rprx-vision",
            "email": "alice@example.com"
          }
        ],
        "decryption": "none",
        "fallbacks": [
          {
            "name": "www.example.com",
            "alpn": "h2",
            "dest": "127.0.0.1:8443"
          }
        ]
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "dest": "www.example.com:443",
          "serverNames": ["www.example.com"],
          "privateKey": "<REALITY_PRIVATE_KEY>",
          "shortIds": ["0123456789abcdef"],
          "maxTimeDiff": 60000,
          "requireMlkem": true
        }
      }
    }
  ]
}
```

### Требование постквантового ML-KEM-768 (`realitySettings.requireMlkem`)

Булева настройка `requireMlkem` (по умолчанию `false`) внутри `streamSettings.realitySettings` (поддерживается и на сервере, и на клиенте):

- `false` (по умолчанию) — принимаются как постквантовые отпечатки/клиенты с `X25519MLKEM768`, так и классические (`X25519` без ML-KEM).
- `true` — строгое требование `X25519MLKEM768`:
  - **На сервере:** клиенты без валидного `X25519MLKEM768` `key_share` в `ClientHello` не проходят REALITY и прозрачно перенаправляются в `dest`/`target` fallback (без утечки факта наличия прокси).
  - **На клиенте:** запрещаются отпечатки без ML-KEM (например, `chrome120`, `safari16`, `edge85`) без тихого отката, а также разрывается соединение, если сервер не согласовал `X25519MLKEM768`.

```json
{
  "streamSettings": {
    "network": "raw",
    "security": "reality",
    "realitySettings": {
      "requireMlkem": true
    }
  }
}
```

### Active Probing Defense (`probeDefense`)

Встроенная защита от активного зондирования и брутфорса — 64-шардовый bounded-memory sliding-window трекер, который отслеживает повторные ошибки по IP-адресу (`reality_short_id`, `reality_replay`, `vless_unknown_uuid`, `scanner`) и временно банит атакующий IP на уровне приёма соединений (TCP и QUIC).

Секция `probeDefense` (или `probe_defense`) в корне конфига **опциональна** и **включена по умолчанию** с безопасными параметрами. При необходимости её можно переопределить или отключить:

```json
{
  "probeDefense": {
    "enabled": true,
    "maxFailures": 10,
    "windowSecs": 60,
    "banSecs": 300,
    "tarpitMs": 0,
    "maxEntries": 65536,
    "webhookUrl": "http://127.0.0.1:9000/probe-alert"
  }
}
```

| Поле | По умолчанию | Описание |
| --- | --- | --- |
| `enabled` | `true` | Включить или выключить защиту. |
| `maxFailures` | `10` | Количество ошибок с одного IP в пределах `windowSecs`, после которого IP банится. |
| `windowSecs` | `60` | Длительность скользящего окна подсчёта ошибок (в секундах). |
| `banSecs` | `300` | Длительность временного бана IP (в секундах). |
| `tarpitMs` | `0` | Опциональная задержка (в мс) перед закрытием/fallback при повторных пробах. |
| `maxEntries` | `65536` | Верхний лимит отслеживаемых IP в памяти (защита от OOM при спуфинге). |
| `webhookUrl` | `null` | Опциональный HTTP POST webhook (`{"event":"probe_defense_ban",...}`) при бане IP. |

Метрики Prometheus: `xrust_probe_defense_events_total{category=...}`, `xrust_probe_defense_bans_total{category=...}`, `xrust_probe_defense_active_bans`.

### Клиентские группы (`proxyGroups`), подписки (`proxyProviders`) и Clash REST API

XRUST поддерживает клиентские подписки (`proxyProviders` типов `http` и `file` — base64 или плоский список URI `vless://`, `ss://`, `hysteria2://`/`hy2://`, `tuic://`, `anytls://`), группы выбора прокси (`proxyGroups`) с рекурсивным разрешением и защитой от циклов, а также **Clash / sing-box REST + WebSocket API** (`api.type: "clash"` или `"both"` для одновременной работы с Xray gRPC).

Поддерживаемые стратегии `proxyGroups[].type`:

- `select` — ручной выбор узла или вложенной группы (переключается на лету через `PUT /proxies/:name`, выбор сохраняется при hot-reload);
- `url-test` — автоматический выбор самого быстрого живого узла с учётом порога `tolerance` (в мс) и ленивой проверки `lazy`;
- `fallback` — первый доступный узел по порядку;
- `load-balance` — round-robin балансировка по всем живым узлам.

Имя любой группы можно указывать напрямую в `routing.rules[].outboundTag` (и в `dialerProxy`).

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:61000",
    "type": "both",
    "services": ["HandlerService", "StatsService", "RoutingService"],
    "clash": {
      "listen": "127.0.0.1:9090",
      "secret": "CHANGE_ME_SECRET",
      "externalUi": "/var/www/metacubexd",
      "corsAllowOrigins": ["*"]
    }
  },
  "proxyProviders": [
    {
      "name": "main-sub",
      "type": "http",
      "url": "https://sub.example.com/api/v1/client/subscribe?token=SECRET",
      "interval": 3600
    },
    {
      "name": "local-nodes",
      "type": "file",
      "path": "/etc/xrust/nodes.txt",
      "interval": 300
    }
  ],
  "proxyGroups": [
    {
      "name": "PROXY",
      "type": "select",
      "proxies": ["AUTO-FAST", "FAILOVER", "BALANCED", "direct"],
      "use": ["main-sub"]
    },
    {
      "name": "AUTO-FAST",
      "type": "url-test",
      "proxies": ["eu-de-1", "eu-nl-1"],
      "use": ["main-sub"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 300,
      "tolerance": 50,
      "lazy": true
    },
    {
      "name": "FAILOVER",
      "type": "fallback",
      "proxies": ["eu-de-1", "eu-nl-1"],
      "use": ["local-nodes"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 180
    },
    {
      "name": "BALANCED",
      "type": "load-balance",
      "proxies": ["eu-de-1", "eu-nl-1"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 300
    }
  ],
  "inbounds": [
    {
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "mixed"
    }
  ],
  "outbounds": [
    {
      "tag": "eu-de-1",
      "protocol": "vless",
      "settings": {
        "address": "de1.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none",
        "flow": "xtls-rprx-vision"
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.example.com",
          "fingerprint": "chrome",
          "publicKey": "<REALITY_PUBLIC_KEY>",
          "shortId": "0123456789abcdef"
        }
      }
    },
    {
      "tag": "eu-nl-1",
      "protocol": "hysteria2",
      "settings": {
        "address": "nl1.example.com",
        "port": 443,
        "password": "CHANGE_ME_PASSWORD"
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "ip": ["geoip:private"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "domain": ["geosite:category-ai-!cn"],
        "outboundTag": "BALANCED"
      },
      {
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": "PROXY"
      }
    ]
  }
}
```

> Если Xray gRPC не нужен, укажите `"type": "clash"` (без `tag`/`listen`/`services`). Подробнее о подключении веб-дашбордов **MetacubeXD / Yacd**: [docs/guides/api-and-remnanode.md](docs/guides/api-and-remnanode.md).

#### Управление через Clash REST API (`curl`)

```sh
API="http://127.0.0.1:9090"
AUTH="Authorization: Bearer CHANGE_ME_SECRET"

# Все прокси и proxyGroups (с текущим выбором `now` и списком `all`)
curl -s -H "$AUTH" "$API/proxies"

# Переключить активный узел в select-группе PROXY
curl -s -X PUT -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"eu-nl-1"}' \
  "$API/proxies/PROXY"

# Список всех proxyGroups (также поддерживаются /group/:name и /group/:name/delay)
curl -s -H "$AUTH" "$API/group"

# Замерить задержку конкретного узла
curl -s -H "$AUTH" \
  "$API/proxies/eu-de-1/delay?url=https://www.gstatic.com/generate_204&timeout=5000"

# Список загруженных подписок (proxyProviders) и их узлов
curl -s -H "$AUTH" "$API/providers/proxies"

# Активные соединения (JSON или WebSocket stream)
curl -s -H "$AUTH" "$API/connections"

# Закрыть все активные соединения (или одно по ID: DELETE /connections/<id>)
curl -s -X DELETE -H "$AUTH" "$API/connections"
```

### Desktop TUN и `autoRoute` (Linux / macOS / Windows)

Нативный `tun`-инбаунд поддерживает встроенный кроссплатформенный менеджер `autoRoute` (`tun_auto_route`), который сам настраивает интерфейс, IPv4/IPv6-адреса, системные маршруты по умолчанию, обход шлюза и DNS — и автоматически откатывает все изменения при остановке или ошибке (`pre_cleanup` + пошаговый rollback).

Поддерживаются два варианта записи в `inbounds[].settings.autoRoute`:

1. **Короткая форма (`"autoRoute": true`):** наследует `name`, `mtu` и `address` (или `gateway`) из `tun.settings`; если адрес не задан, автоматически использует `198.18.0.1/30`.

```json
{
  "inbounds": [
    {
      "tag": "tun-in",
      "protocol": "tun",
      "settings": {
        "name": "xrust0",
        "mtu": 1500,
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "autoRoute": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    }
  ]
}
```

2. **Полный объект (`autoRoute: { ... }`):** тонкая настройка `strictRoute`, автодетекта физического шлюза (`autoDetectInterface`), списков исключений/включений (`excludeCidrs`, `includeCidrs`) и системных `dnsServers`.

```json
{
  "inbounds": [
    {
      "tag": "tun-in",
      "protocol": "tun",
      "settings": {
        "name": "xrust0",
        "mtu": 1500,
        "autoRoute": {
          "enabled": true,
          "interfaceName": "xrust0",
          "inet4Address": "172.19.0.1/30",
          "inet6Address": "fdfe:dcba:9876::1/126",
          "mtu": 1500,
          "strictRoute": true,
          "autoDetectInterface": true,
          "excludeCidrs": [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7"
          ],
          "includeCidrs": [],
          "dnsServers": ["172.19.0.2"]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none"
      },
      "streamSettings": {
        "sockopt": { "mark": 255 }
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": { "mark": 255 }
      }
    }
  ]
}
```

Требования по ОС:

- **Linux:** `root` или `CAP_NET_ADMIN` + `/dev/net/tun` (управление через `ip rule` / `ip route`, таблица `2022`, метка обхода `bypassMark` по умолчанию `255` — выставляйте `"mark": 255` на исходящих).
- **macOS:** запуск от `root` (`sudo`); имя `utun` назначается ядром автоматически (`ifconfig` / `route`).
- **Windows:** запуск от имени Администратора и библиотека `wintun.dll` рядом с `xrust.exe` (`netsh` / `route`).

### Linux TPROXY и `autoRedirect` (nftables)

Корневая секция `autoRedirect` (`NftablesRedirect`) на Linux автоматически разворачивает таблицу `nftables` и правила policy routing (`ip rule` / `ip route`) для прозрачного перехвата TCP и UDP через `TPROXY` (или TCP через `REDIRECT`), а при завершении или hot-reload корректно удаляет свои правила.

| Поле | По умолчанию | Описание |
| --- | --- | --- |
| `enabled` | `false` | Включить автоматическое управление `nftables` и policy routing. |
| `mode` | `"tproxy"` | Режим перехвата: `"tproxy"` (TCP + UDP без NAT) или `"redirect"` (TCP NAT). |
| `tproxyPort` | `12345` | Локальный порт `dokodemo-door` инбаунда, принимающего перехваченный трафик. |
| `fwmark` | `1` | Метка `nftables` для маршрутизации перехваченных пакетов в локальный сокет (должна отличаться от `bypassMark`). |
| `routeTable` | `100` | Таблица маршрутизации Linux для `local default dev lo`. |
| `bypassMark` | `255` | `SO_MARK` исходящих сокетов `xrust` для защиты от петли маршрутизации. |
| `tableName` | `"xrust_tproxy"` | Имя таблицы `nftables` в семействе `inet`. |
| `enableIpv6` | `true` | Включить перехват IPv6-трафика. |
| `enableUdp` | `true` | Включить перехват UDP-трафика (в режиме `"tproxy"`). |
| `dnsHijackPort` | `null` | Опциональный локальный порт для перехвата DNS-запросов (TCP/UDP 53). |
| `bypassCidrs` | встроенные приватные | Список CIDR, идущих в обход перехвата (если пуст, используются все приватные/локальные диапазоны IPv4 и IPv6). |
| `interfaces` | `[]` | Опциональный список входных сетевых интерфейсов для цепочки `prerouting` (например, `["eth0", "br-lan"]`). |
| `excludeUids` | `[]` | Опциональный список локальных UID ОС, исключённых из цепочки `output`. |

```json
{
  "autoRedirect": {
    "enabled": true,
    "mode": "tproxy",
    "tproxyPort": 12345,
    "fwmark": 1,
    "routeTable": 100,
    "bypassMark": 255,
    "tableName": "xrust_tproxy",
    "enableIpv6": true,
    "enableUdp": true,
    "dnsHijackPort": 1053,
    "bypassCidrs": [
      "10.0.0.0/8",
      "127.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "fc00::/7",
      "fe80::/10"
    ],
    "interfaces": ["eth0", "br-lan"],
    "excludeUids": [0]
  },
  "inbounds": [
    {
      "tag": "tproxy-in",
      "listen": "::",
      "port": 12345,
      "protocol": "dokodemo-door",
      "settings": {
        "network": "tcp,udp",
        "followRedirect": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      },
      "streamSettings": {
        "sockopt": {
          "tproxy": "tproxy"
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none",
        "flow": "xtls-rprx-vision"
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.example.com",
          "fingerprint": "chrome",
          "publicKey": "<REALITY_PUBLIC_KEY>",
          "shortId": "0123456789abcdef"
        },
        "sockopt": {
          "mark": 255
        }
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "mark": 255
        }
      }
    }
  ]
}
```

> **Важно:** требуются права `root` или capabilities `CAP_NET_ADMIN` + `CAP_NET_RAW`. У всех исходящих (`outbounds`) необходимо выставлять `"sockopt": { "mark": 255 }` (значение `autoRedirect.bypassMark`), иначе трафик ядра попадёт в петлю. Не включайте одновременно `autoRedirect` и TUN `autoRoute`.

### Маршрутизация по процессам (`processName`, `packageName`, `uid` и `.srs`)

Правила маршрутизации `routing.rules[]` поддерживают сопоставление локального процесса-владельца сокета (для TUN, TPROXY, Linux `REDIRECT`, SOCKS5/HTTP):

- **`processName`** (алиас `process_name`) — сопоставляет как имя бинарника (`comm` / basename, без учёта регистра), так и **полный путь к исполняемому файлу** (`processPath` из `/proc/<pid>/exe`, например `"/usr/bin/curl"`), а также регулярные выражения с префиксом `regexp:` (например, `"regexp:^/opt/browsers/"`).
- **`packageName`** (алиас `package_name`) — имя Android-пакета (через `/data/system/packages.list`), поддерживает точное совпадение и `regexp:`.
- **`uid`** — массив числовых UID пользователя ОС.
- **Бинарные `.srs` rule-sets:** поддерживаются условия `process_name` и `package_name` внутри наборов правил sing-box (`.srs`, v1–v3).
- **Нулевые накладные расходы, когда не используется:** маршрутизатор хранит lock-free атомарный флаг наличия процессных правил (и `.srs` с процессными условиями). Если таких правил нет, сопоставление сокетов через `NETLINK_SOCK_DIAG` / `/proc` вообще не вызывается.

```json
{
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "ruleSets": [
      {
        "tag": "local-apps",
        "type": "local",
        "format": "binary",
        "path": "/etc/xrust/rules/apps-process.srs"
      }
    ],
    "rules": [
      {
        "type": "field",
        "processName": [
          "qbittorrent",
          "/usr/bin/transmission-daemon",
          "regexp:^/opt/steam/"
        ],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "packageName": [
          "org.telegram.messenger",
          "regexp:^com\\.whatsapp"
        ],
        "outboundTag": "proxy"
      },
      {
        "type": "field",
        "uid": [1000, 1001],
        "outboundTag": "proxy"
      },
      {
        "type": "field",
        "ruleSet": ["local-apps"],
        "outboundTag": "proxy"
      }
    ]
  }
}
```

### VLESS Encryption (`mlkem768x25519plus`), `security: "none"`, Vision, Finalmask и PROXY protocol

XRUST полностью поддерживает постквантовое шифрование VLESS (`mlkem768x25519plus` из Xray 25/26) — аутентификация X25519 или ML-KEM-768 + эфемерный постквантовый PFS-обмен ML-KEM-768+X25519, 0-RTT/1-RTT тикеты сессий, режимы обфускации `native` / `xorpub` / `random` и настраиваемый паддинг.

Это позволяет использовать VLESS с `"security": "none"` (без внешнего TLS), сохраняя совместимость с `flow: "xtls-rprx-vision"` и конвейером `streamSettings.finalmask.tcp` (включая `fragment` и `proxy-protocol` v1/v2).

Сгенерировать пару `decryption` (сервер) / `encryption` (клиент):

```sh
xrust vlessenc
```

Команда выведет готовые строки для X25519 и постквантовой аутентификации ML-KEM-768 (при необходимости замените режим `native` на `xorpub` или `random` с обеих сторон; клиент поддерживает `0rtt` и `1rtt`).

#### Сервер (`decryption` + `security: "none"` + `finalmask.tcp`)

```json
{
  "inbounds": [
    {
      "tag": "vless-enc-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "11111111-1111-1111-1111-111111111111",
            "flow": "xtls-rprx-vision",
            "email": "alice@example.com"
          }
        ],
        "decryption": "mlkem768x25519plus.random.600s.<SERVER_PRIVATE_KEY_OR_SEED>"
      },
      "streamSettings": {
        "network": "raw",
        "security": "none",
        "finalmask": {
          "tcp": [
            {
              "type": "proxy-protocol",
              "settings": {
                "version": 2
              }
            }
          ]
        }
      }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" }
  ]
}
```

#### Клиент (`encryption` + `security: "none"` + Vision + `fragment` + `proxy-protocol`)

```json
{
  "outbounds": [
    {
      "tag": "vless-enc-out",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "mlkem768x25519plus.random.0rtt.<SERVER_PUBLIC_KEY>",
        "flow": "xtls-rprx-vision"
      },
      "streamSettings": {
        "network": "raw",
        "security": "none",
        "finalmask": {
          "tcp": [
            {
              "type": "fragment",
              "settings": {
                "packets": "1-3",
                "length": "50-150",
                "delay": "5-15",
                "maxSplit": "4-8"
              }
            },
            {
              "type": "proxy-protocol",
              "settings": {
                "version": 2
              }
            }
          ]
        }
      }
    }
  ]
}
```

> **Правила `finalmask.tcp`:**
> - `proxy-protocol` (`version`: `1` или `2`, по умолчанию `2`) может встречаться не более одного раза и **должен быть последним элементом** массива `finalmask.tcp` — заголовок HAProxy PROXY идёт по сети самым первым и не маскируется.
> - Для `fragment` с `"security": "none"` используйте `"packets": "1-3"` (или `""` для всех записей); значение `"packets": "tlshello"` применяется при наличии внешнего TLS/REALITY.
> - Также в `finalmask.tcp` доступны маски `noise`, `header-custom`, `header/http`, `header/dns`, `filter`, `sudoku`, `realm`, `xmc`.

### Диагностика и строгая проверка (`xrust doctor` и `xrust check --strict`)

#### `xrust check --strict` — строгий линтер конфигурации

Проверяет синтаксис JSON/JSONC, загружает конфиг и дополнительно прогоняет дерево параметров по статическим схемам всех протоколов, выявляя опечатки и неизвестные поля (без вывода секретов в лог):

```sh
# Проверка одного конфига (или директории -confdir) в строгом режиме
xrust check --strict -c /etc/xrust/config.json
xrust check --strict --json -c /etc/xrust/config.json
xrust check --strict -confdir /etc/xrust/conf.d
```

#### `xrust doctor` — комплексная диагностика конфига, сети и ОС

```sh
# Полная диагностика с проверкой конфига (на русском или английском, также доступен --json)
xrust doctor -c /etc/xrust/config.json --lang ru
xrust doctor -c /etc/xrust/config.json --json

# Офлайн-режим (без сетевых проверок) или с настраиваемым таймаутом
xrust doctor -c /etc/xrust/config.json --offline
xrust doctor -c /etc/xrust/config.json --timeout 10

# Быстрая проверка цели для REALITY (DNS, TCP RTT, TLS 1.3, HTTP/2 ALPN, X25519MLKEM768)
xrust probe www.example.com:443 --sni www.example.com --lang ru
```

Что проверяет `xrust doctor`:

- **Определение Docker / контейнеров:** автоматически распознаёт среду контейнера (`/.dockerenv`, `/run/.containerenv`, cgroups) и адаптирует хостовые проверки (файрвол, локальные веб-серверы, NTP-демон) без ложных предупреждений.
- **REALITY, selfsteal и TLS:** доступность `dest`/`target`, selfsteal SNI / `xver` / Unix-сокеты, `serverNames`, `shortIds`, `maxTimeDiff`, срок действия и валидность цепочек сертификатов TLS/QUIC.
- **Исходящие порты и файрвол:** проверка блокировки нестандартных/высоких исходящих TCP-портов (egress firewall probe), наличие активного файрвола (`ufw`/`nftables`/`iptables`/`firewalld`), открытых инбаундов без аутентификации и экспозиции Clash API.
- **`proxyGroups` и `proxyProviders`:** циклические зависимости групп, несуществующие участники/провайдеры, неверные типы, пустые группы и ссылки в `routing.rules[]` / `dialerProxy`.
- **TUN `autoRoute` и Linux `autoRedirect`:** конфликт одновременного включения `autoRoute` и `autoRedirect`, отсутствие парного `dokodemo-door` TPROXY-инбаунда, невалидные порты, `fwmark` и совпадение `fwmark == bypassMark`.
- **Система и сеть:** BBR, `sysctl`-буферы, лимиты `ulimit -n`, поддержка ядром kTLS и `io_uring`, MTU/PMTU, разрешение DNS и синхронизация времени NTP.

### Совместимость с Xray-core v26.12.22 и v26.12.31

В XRUST перенесены актуальные изменения формата конфигурации и протоколов Xray-core v26.12.22 и v26.12.31:

#### 1. `freedom` outbound `firewall` с `reply` (замена `finalRules` и `blackhole`/`block`)

В outbound `freedom` добавлено поле `firewall` (заменяет устаревшее `finalRules`, которое пока сохраняется для совместимости с предупреждением в лог). В каждом правиле можно указать `reply`:

- `{"type": "none"}` — тихий сброс соединения (по умолчанию);
- `{"type": "http"}` — вернуть HTTP `403 Forbidden`;
- `{"type": "custom", "customResponseData": "<base64>"}` — отправить произвольный байтовый ответ (в Base64) перед закрытием.

Устаревшие outbound-протоколы `blackhole` и `block` по-прежнему работают, но выводят предупреждение об устаревании в логах с рекомендацией перейти на `freedom` + `firewall`.

```json
{
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {
        "targetStrategy": "AsIs",
        "firewall": [
          {
            "action": "block",
            "domain": ["geosite:category-ads-all"],
            "reply": { "type": "http" }
          },
          {
            "action": "block",
            "ip": ["geoip:private"],
            "port": "25,465,587",
            "network": "tcp",
            "reply": {
              "type": "custom",
              "customResponseData": "NTUwIEJsb2NrZWQNCg=="
            }
          }
        ]
      }
    }
  ]
}
```

#### 2. Плоские `settings` у исходящих `vless`, `shadowsocks`, `socks`, `http`

Поддерживается новый плоский формат `settings` без массивов `vnext` / `servers`. Старый формат (`vnext` у VLESS и `servers` у Shadowsocks/SOCKS/HTTP) по-прежнему работает и выводит предупреждение о депрекации в лог.

```json
{
  "outbounds": [
    {
      "tag": "vless-flat",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none",
        "flow": "xtls-rprx-vision"
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.example.com",
          "fingerprint": "chrome",
          "publicKey": "<REALITY_PUBLIC_KEY>",
          "shortId": "0123456789abcdef"
        }
      }
    },
    {
      "tag": "ss-flat",
      "protocol": "shadowsocks",
      "settings": {
        "address": "ss.example.com",
        "port": 8388,
        "method": "2022-blake3-aes-128-gcm",
        "password": "<BASE64_KEY>"
      }
    },
    {
      "tag": "socks-flat",
      "protocol": "socks",
      "settings": {
        "address": "127.0.0.1",
        "port": 1080,
        "user": "alice",
        "pass": "secret"
      }
    },
    {
      "tag": "http-flat",
      "protocol": "http",
      "settings": {
        "address": "127.0.0.1",
        "port": 8080,
        "user": "alice",
        "pass": "secret"
      }
    }
  ]
}
```

#### 3. VLESS `settings.multiplex` и расширенный `mux`

В плоском (и `vnext`) `vless`-outbound можно задать `settings.multiplex` (а также использовать те же поля в `outbound.mux`):

| Поле | Описание |
| --- | --- |
| `enabled` | Включить мультиплексирование (в `settings.multiplex` по умолчанию `true`) |
| `maxInnerConns` (алиас `concurrency`) | Максимум внутренних TCP-потоков на один carrier |
| `xudpMaxInnerConns` (алиас `xudpConcurrency`) | Максимум XUDP-потоков |
| `xudpProxyUDP443` | Политика для UDP/443 (`"reject"`, `"allow"`, `"skip"`) |
| `maxReuseTimes` | Максимум переиспользований TCP carrier |
| `xudpMaxReuseTimes` | Максимум переиспользований XUDP carrier |

```json
{
  "outbounds": [
    {
      "tag": "vless-mux",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none",
        "multiplex": {
          "enabled": true,
          "maxInnerConns": 8,
          "xudpMaxInnerConns": 16,
          "xudpProxyUDP443": "reject",
          "maxReuseTimes": 64,
          "xudpMaxReuseTimes": 128
        }
      }
    }
  ]
}
```

#### 4. Маршрутизация `userLevel` и суффикс VLESS UUID `:xxxx` (`vlessRoute`)

- В `routing.rules[]` поддерживается поле `userLevel` — число или строка с диапазонами (например, `"1,3-5"`). Значение `0` работает как wildcard.
- В VLESS-клиенте можно добавить суффикс `:xxxx` (4 hex-цифры, например `11111111-1111-1111-1111-111111111111:01ab`) к UUID — ядро автоматически извлекает `vlessRoute` (16-битное число) и передаёт его в маршрутизатор для правил с `vlessRoute`.

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "userLevel": "1,3-5",
        "outboundTag": "premium-egress"
      },
      {
        "type": "field",
        "vlessRoute": "427",
        "outboundTag": "special-egress"
      }
    ]
  }
}
```

#### 5. DNS-схемы `udp://` и `udp+local://`

В секции `dns.servers[]` поддерживаются явные схемы `udp://` и `udp+local://` (порт по умолчанию `53`, можно указать порт в адресе или отдельным полем `port`):

```json
{
  "dns": {
    "servers": [
      "udp://1.1.1.1",
      "udp+local://8.8.8.8",
      "udp://9.9.9.9:5353",
      {
        "address": "udp+local://1.0.0.1",
        "port": 5300
      }
    ]
  }
}
```

#### 6. Нативный SMUX v1 поверх VLESS (TCP и UDP)

XRUST поддерживает нативный **SMUX v1** (sing-mux carrier v0/v1) поверх VLESS для TCP и UDP — без Mux.Cool. Настраивается блоком `smux` у VLESS outbound:

| Поле | Описание |
| --- | --- |
| `enabled` | Включить SMUX v1 (`true`/`false`) |
| `protocol` | Протокол мультиплексора (`"smux"` или `""`) |
| `padding` | Включить паддинг фреймов (`true`/`false`) |
| `onlyTcp` | Мультиплексировать только TCP, не отправляя UDP в SMUX (`true`/`false`) |
| `maxConnections` | Максимум carrier-соединений в пуле (до `8`) |
| `minStreams` | Минимум потоков перед открытием нового carrier |
| `maxStreams` | Максимум потоков на один carrier (не сочетается с `minStreams` и `maxConnections`) |
| `logicalHalfClose` | Режим логического half-close (`"off"` или `""`) |

```json
{
  "outbounds": [
    {
      "tag": "vless-smux",
      "protocol": "vless",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none"
      },
      "smux": {
        "enabled": true,
        "protocol": "smux",
        "padding": true,
        "onlyTcp": false,
        "maxConnections": 4,
        "minStreams": 4,
        "logicalHalfClose": "off"
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.example.com",
          "fingerprint": "chrome",
          "publicKey": "<REALITY_PUBLIC_KEY>",
          "shortId": "0123456789abcdef"
        }
      }
    }
  ]
}
```

### Встроенный Torrent Blocker (`tblocker`, `local` и `global`)

В любое правило маршрутизации `routing.rules[]` можно добавить блокировку торрент-трафика, временный бан и отправку уведомлений:

- `action` — список действий (массив или строка через запятую):
  - `blockTraffic` — немедленно оборвать текущее соединение/датаграмму;
  - `banUser` — временно заблокировать пользователя (по `email` или UUID);
  - `banIP` — временно заблокировать исходный IP клиента.
- `userBanDuration` / `ipBanDuration` — длительность бана (`s`, `m`, `h`, `d`, например `"1h30m"`; по умолчанию `"30m"`).
- `banScope` — область действия бана:
  - `"local"` (по умолчанию) — бан действует только в памяти текущей ноды;
  - `"global"` — помимо локальной обработки (если включена) ядро отправляет глобальный бан через `globalBan` HTTP/HTTPS-хук и передаёт `"banScope": "global"` + `"banDurationSec"` в `webhook`.
- `webhook` — отправка отчётов в локальный/панельный коллектор (например, Remnanode → Torrent Blocker в панели Remnawave): `url`, `deduplication` (в секундах).
- `globalBan` — настраиваемый HTTP/HTTPS-хук для интеграции с внешней панелью или API блокировки пользователей на всех нодах:
  - `url` — URL (HTTP или HTTPS); поддерживает плейсхолдеры `{email}`, `{uuid}`, `{ip}`, `{duration}` (URL-экранируются);
  - `token` — Bearer-токен (передаётся в заголовке `Authorization: Bearer <token>`);
  - `method` — HTTP-метод: `"POST"` (по умолчанию), `"PUT"` или `"PATCH"`;
  - `headers` — произвольные HTTP-заголовки (`{"X-Custom": "value"}`);
  - `body` — шаблон тела запроса с плейсхолдерами `{email}`, `{uuid}`, `{ip}`, `{duration}` (безопасно JSON-экранируются); если не задан, отправляется стандартный JSON с полями `email`, `uuid`, `ip`, `banScope`, `banDurationSec`, `reason`, `ts`;
  - `deduplication` — окно дедупликации повторных срабатываний в секундах.

#### Как работает нативное распознавание `bittorrent`

Для автоматического распознавания `bittorrent` в нативном маршрутизаторе включите на входе `"sniffing": {"enabled": true}`. С `metadataOnly: true` содержимое не проверяется. `bittorrent` — условие правила, не значение `destOverride`.

- **TCP:** начало рукопожатия BitTorrent (`\x13BitTorrent protocol`) или открытый HTTP GET к трекеру (`info_hash` вместе с `peer_id`, для `scrape` достаточно `info_hash`). Имена параметров проверяются после URL-декодирования. Значения `info_hash` и `peer_id` должны содержать по 20 байт после декодирования. Это правило действует и для абсолютных HTTP-адресов. `destOverride: ["http"]` использует `Host` и для такого запроса; `routeOnly` и исключения сохраняются.
- **UDP:** µTP v1 SYN или DATA с началом рукопожатия, DHT/KRPC, `connect` и `announce` с `peer_id` в стиле Azureus у UDP-трекера, локальное обнаружение `BT-SEARCH`. Датаграммы не склеиваются. Уже открытый маршрут к той же цели повторно не классифицируется.

Проверяется видимое начало трафика, а не содержимое HTTPS или зашифрованного обмена пиров. Обнаружение соседей и запрос DHT не доказывают скачивание. Все совпадения запускают действия выбранного правила: начните с `blockTraffic` без банов, особенно если клиенты делят один IP за NAT.

#### Пример 1: локальный режим (`banScope: "local"`) + отчёт в Remnanode (`webhook`)

```json
{
  "inbounds": [
    {
      "tag": "vless-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      },
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "alice@example.com" }
        ],
        "decryption": "none"
      }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "TORRENT", "protocol": "freedom", "settings": { "firewall": [{ "action": "block" }] } }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "TORRENT",
        "action": ["blockTraffic"],
        "banScope": "local",
        "webhook": {
          "url": "http://127.0.0.1:61750/tblocker",
          "deduplication": 60
        }
      }
    ]
  }
}
```

#### Пример 2: глобальный режим (`banScope: "global"`) с `globalBan` HTTPS-хуком

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "TORRENT",
        "action": ["blockTraffic", "banUser"],
        "userBanDuration": "1h",
        "banScope": "global",
        "globalBan": {
          "url": "https://panel.example.com/api/internal/torrent-ban/{uuid}",
          "method": "POST",
          "token": "YOUR_SECRET_BEARER_TOKEN",
          "headers": {
            "X-Node-Name": "de-fra-01"
          },
          "body": "{\"email\":\"{email}\",\"uuid\":\"{uuid}\",\"ip\":\"{ip}\",\"durationSec\":{duration}}",
          "deduplication": 120
        }
      }
    ]
  }
}
```

### Ограничение скорости (`speedLimit`, `local` и `global` через Redis)

Лимит общий на все TCP- и UDP-соединения одного пользователя (по `email`, без него по UUID). Скачивание и отдача считаются раздельно: `"50Mbit"` даёт до 50 Мбит/с в каждую сторону.

| Поле | Что ограничивает |
| --- | --- |
| `speedLimit` | оба направления |
| `uplinkSpeedLimit` | отдачу (от клиента), перекрывает `speedLimit` |
| `downlinkSpeedLimit` | скачивание (к клиенту), перекрывает `speedLimit` |
| `speedBurst` | объём, который можно передать рывком сверх темпа (`"2MB"`, `"4MiB"`); по умолчанию 1/10 секунды трафика, от 16 КиБ до 4 МиБ |
| `speedScope` | `"local"` (по умолчанию — лимит действует отдельно на каждой ноде) или `"global"` (единый лимит пользователя на весь кластер нод через Redis) |
| `speedRedis` | Настройки подключения к Redis при `speedScope: "global"` |

Единицы скорости: `Kbit`, `Mbit`, `Gbit` (или `Kbps`, `Mbps`, `Gbps`) — это биты; `KB/s`, `MB/s`, `MiB/s` — байты (регистр важен). `"0"` — без лимита. Число без единицы — ошибка конфига.

Приоритет правил: **поля клиента → его уровень (`policy.levels.<level>`) → уровень `0` (`policy.levels."0"`) → общий `policy.speedLimit`** (действует, только если у уровня `0` лимита нет). Уровень без лимита наследует лимит по умолчанию, поэтому снять ограничение с отдельного пользователя можно только через `"speedLimit": "0"` у самого клиента.

На Linux для Vision и прямого TCP лимит работает поверх `splice(2)` (без копирования данных через процесс); на XHTTP, gRPC, WebSocket и Hysteria 2 `splice` не применяется независимо от лимита.

#### Remnawave: один лимит на всех (`local`)

Задайте лимит в профиле конфигурации, **только в `policy.levels."0"`**:

```json
{
  "policy": {
    "levels": {
      "0": {
        "speedLimit": "100Mbit"
      }
    }
  }
}
```

Каждый пользователь получает свои 100 Мбит/с на каждой ноде с этим профилем. Remnanode переписывает секцию `policy` и оставляет из неё только уровень `0`, поэтому `policy.speedLimit` и другие уровни из панели до ядра не доходят. Разные лимиты разным пользователям через панель задать нельзя: все добавляются с уровнем `0`.

Чтобы редактор панели не ругался на эти поля, поставьте [патч панели](#патч-панели-remnawave).

#### Standalone: разные лимиты (`local`)

Уровни задаются в `policy.levels`, личный лимит — прямо у VLESS-клиента (фрагмент конфига):

```json
{
  "policy": {
    "levels": {
      "0": { "speedLimit": "50Mbit" },
      "1": {
        "downlinkSpeedLimit": "300Mbit",
        "uplinkSpeedLimit": "100Mbit",
        "speedBurst": "4MiB"
      }
    }
  },
  "inbounds": [
    {
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "basic" },
          { "id": "22222222-2222-2222-2222-222222222222", "email": "plus", "level": 1 },
          { "id": "33333333-3333-3333-3333-333333333333", "email": "admin", "speedLimit": "0" }
        ]
      }
    }
  ]
}
```

#### Распределённый лимит на кластер нод (`speedScope: "global"` + Redis)

При `"speedScope": "global"` несколько нод XRUST делят общий лимит пользователя через Redis (поддерживаются `redis://` и TLS `rediss://` с ACL `username:password` и выбором номера БД):

- **Пропорциональное распределение по спросу:** каждая нода раз в `syncIntervalMs` публикует текущий спрос (фактический трафик пользователя на этой ноде) и получает долю от общего лимита пропорционально реальной нагрузке — если пользователь качает только с одной ноды, он получает 100% своего лимита; если с двух одновременно, квота делится пропорционально спросу (с минимальным порогом 16 КиБ/с, чтобы не «задушить» новое соединение).
- **Fail-safe поведение:** при потере связи с Redis или таймауте I/O (2 секунды) соединения не рвутся — нода автоматически откатывается на локальный лимит и продолжает попытки переподключения в фоне с ограничением частоты предупреждений в лог (раз в 30 секунд).

Параметры `policy.speedRedis`:

| Поле | Описание | По умолчанию |
| --- | --- | --- |
| `url` | Адрес Redis (`redis://[user:pass@]host[:port][/db]` или `rediss://...`) | обязательное |
| `nodeId` | Уникальный идентификатор ноды в кластере | hostname / случайный ID |
| `keyPrefix` | Префикс ключей в Redis | `"xrust:speed:"` |
| `syncIntervalMs` | Интервал синхронизации в мс (ограничен диапазоном `250..10000`) | `1000` |
| `ttlSec` | TTL ключей ноды в Redis в секундах (минимум `1`) | `max(4, ceil(3 * syncIntervalMs / 1000))` |

```json
{
  "policy": {
    "speedScope": "global",
    "speedRedis": {
      "url": "rediss://xrust:secret@redis.internal.example.com:6379/0",
      "nodeId": "eu-nl-01",
      "keyPrefix": "xrust:speed:",
      "syncIntervalMs": 1000,
      "ttlSec": 4
    },
    "levels": {
      "0": {
        "downlinkSpeedLimit": "200Mbit",
        "uplinkSpeedLimit": "100Mbit",
        "speedBurst": "2MiB"
      }
    }
  }
}
```

##### Быстрое развёртывание Redis одной командой

Для быстрого запуска защищённого Redis (`redis:7-alpine`, отключённый `default`, выделенный ACL-пользователь с доступом только к префиксу `xrust:speed:*` и минимальному набору команд, без записи на диск) используйте скрипт [`deploy/setup-speed-redis.sh`](deploy/setup-speed-redis.sh):

```sh
sudo ./deploy/setup-speed-redis.sh --bind 10.8.0.1
```

Или напрямую с GitHub:

```sh
curl -fsSL https://raw.githubusercontent.com/xrustnet/xrust/main/deploy/setup-speed-redis.sh -o /tmp/setup-speed-redis.sh && sudo bash /tmp/setup-speed-redis.sh --bind 10.8.0.1; rm -f /tmp/setup-speed-redis.sh
```

Скрипт сгенерирует случайный пароль, поднимет контейнер через Docker Compose в `/opt/xrust-speed-redis` и выведет готовые логин, пароль, URL подключения и JSON-фрагмент `policy`. Поддерживаются флаги `--bind`, `--port`, `--user`, `--prefix`, `--dir` и `--uninstall` (полное удаление контейнера и каталога).

> **Рекомендация по сети:** для связи нод с Redis рекомендуется использовать **WireGuard** (или частную VPN-сеть / внутреннюю сеть дата-центра) и привязывать Redis к внутреннему IP (например, `--bind 10.8.0.1`). Это обеспечивает более стабильное соединение, меньший джиттер синхронизации и шифрованный транспорт без публикации порта Redis в интернет. Если ноды подключаются к Redis через публичный интернет, используйте TLS (`rediss://...`).

### Системная статистика и телеметрия

Встроенный gRPC API статистики (`StatsService`, совместимый с Xray-core и Remnanode) усилен и дополнен:

- **`GetSysStats`:** возвращает актуальные системные метрики процесса — `Alloc` / RSS, использование Swap и количество потоков ОС (`NumGoroutine` / Threads) на Linux.
- **`statsUserOnline`:** строго соблюдается настройка `policy.levels.<level>.statsUserOnline` — подсчёт онлайн-соединений пользователя ведётся только для уровней с включённым флагом.
- **Поуровневый учёт трафика (per-level metering):** счётчики `statsUserUplink` и `statsUserDownlink` корректно применяются с учётом уровня пользователя во всех поддерживаемых протоколах — **VLESS**, **Hysteria 2** и **Shadowsocks**.

```json
{
  "stats": {},
  "policy": {
    "levels": {
      "0": {
        "statsUserUplink": true,
        "statsUserDownlink": true,
        "statsUserOnline": true
      }
    },
    "system": {
      "statsInboundUplink": true,
      "statsInboundDownlink": true,
      "statsOutboundUplink": true,
      "statsOutboundDownlink": true
    }
  }
}
```

### Логирование по инбаундам (`log.inbounds[]`)

В секции `log` можно задать отдельные настройки для нужных `inboundTag` (`access`, `error`, `loglevel`, `maskAddress`). Всё неуказанное наследуется от общего `log`.

```json
{
  "log": {
    "access": "none",
    "error": "",
    "loglevel": "warning",
    "maskAddress": "half",
    "inbounds": [
      {
        "inboundTag": ["1", "2"],
        "access": "/var/log/xrust/access-12.log",
        "maskAddress": "none"
      },
      {
        "inboundTag": "3",
        "access": "stdout",
        "maskAddress": "quarter"
      }
    ]
  }
}
```

## Патч панели Remnawave

Необязательный шаг — панель сохранит конфиг и так, если нажать **«Всё равно сохранить»**. Патч [`deploy/patch-remnawave-xrust.sh`](deploy/patch-remnawave-xrust.sh) добавляет в редактор и WASM-валидатор панели поддержку расширений `xrust` (`tblocker`, `log.inbounds[]`, `version`, `hints`, `realitySettings.requireMlkem`, ограничение скорости и соединений на пользователя `speedLimit`/`speedBurst`/`maxConnectionsPerUser`, нативный `tun`-инбаунд и `mixed`, `sockopt.trustedProxyProtocolSources`, дополнительные маски `finalmask`, `observatory.probeURL` и `reverse`) без перезапуска контейнера и умеет настраивать автопатчинг при обновлениях.

```sh
curl -fsSL https://raw.githubusercontent.com/xrustnet/xrust/main/deploy/patch-remnawave-xrust.sh -o /tmp/patch-remnawave-xrust.sh && sh /tmp/patch-remnawave-xrust.sh; rm -f /tmp/patch-remnawave-xrust.sh
```

Чтобы откатить автопатчинг, удалите `docker-compose.override.yml` в папке панели и выполните `docker compose up -d`.

## Сборка

```sh
git clone https://github.com/xrustnet/xrust.git
cd xrust
cargo build --manifest-path prototype/Cargo.toml --locked --release
```

Бинарник появится в `prototype/target/release/xrust`. Cargo сам получает `mironPrivet/reality-rs` по ревизии из `prototype/Cargo.toml` и `prototype/Cargo.lock`. Клонировать и патчить зависимость вручную не нужно. Для сборки в Docker из корня репозитория: `python3 install.py build`.

## Запуск

### Standalone

```sh
./prototype/target/release/xrust check --strict -c config.json
./prototype/target/release/xrust doctor -c config.json --lang ru
./prototype/target/release/xrust run -test -c config.json
./prototype/target/release/xrust run -c config.json
```

### Remnanode

Смонтируйте бинарник вместо Xray и перезапустите контейнер:

```yaml
services:
  remnanode:
    volumes:
      - /absolute/path/to/xrust:/usr/local/bin/xray:ro
```

```sh
docker compose up -d --no-deps remnanode
```

#### Автоустановка и автообновление с откатом

Скрипт [`deploy/xrust-auto/install.sh`](deploy/xrust-auto/install.sh) ставит XRUST на уже работающую Remnanode и дальше сам подтягивает свежие релизы. Образ не нужно обновлять (`docker compose pull`), compose-файл ноды не правится: скрипт создаёт `docker-compose.override.yml`.

```sh
(umask 077; tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSL https://raw.githubusercontent.com/xrustnet/xrust/main/deploy/xrust-auto/install.sh -o "$tmp" && sh "$tmp")
```

Запускать от root. Скрипт:

- сам находит Remnanode: по меткам Docker, в типовых каталогах (`/opt/remnanode`, `/opt/remnawave/node`, `/root/remnanode` и др.) и поиском compose-файлов с любым именем; если нод несколько, предложит выбрать. Путь можно задать явно: `--dir /путь/к/ноде`;
- понимает нестандартные compose: файл не с именем `docker-compose.yml`, нода из нескольких файлов (`-f a.yml -f b.yml`, `include:`), образ из `.env`. У запущенной ноды набор файлов берётся из меток контейнера, иначе укажите `--compose ФАЙЛ[,ФАЙЛ]`. В таком случае вместо `docker-compose.override.yml` создаётся `docker-compose.xrust.yml`, а команды ставятся с явными `-f`;
- берёт всё из действующего compose (образ, переменные, тома, прежний override) и добавляет в override только своё: подмену `/usr/local/bin/xray` и сервис `xrust-updater` на том же образе. Прежний override сохраняется в `xrust-auto/orig/`;
- спрашивает, перезапускать ли ноду для применения ядра. Если нет, ядро ждёт, пока вы сами перезапустите ноду (`docker restart` или Restart в панели). Если да, спросит когда: **1)** сразу после установки и теста ядра, **2)** в заданное время (24-часовой формат `ЧЧ:ММ`, время сервера, ежедневно).

Как это работает:

- `xrust-updater` раз в 6 часов смотрит последний релиз, проверяет отсоединённую RSA-SHA256 подпись файла `.sha256` закреплённым публичным ключом XRUST, сверяет sha256 бинаря с подписанным `.sha256` и `digest` из GitHub API и только затем проверяет `version`. Без валидной подписи релиз не принимается; для офлайн-пина можно явно задать `--pin-sha256` (или `XRUST_PIN_SHA256`) — это единственный допустимый обход подписи. Версией считается тег вместе с хешем, поэтому релиз, перезалитый под тем же тегом, тоже подхватывается.
- Перед перезапуском ядро проверяется командой `-test` на конфиге той же формы, что отдаёт нода. Не прошло: нода не перезапускается.
- Ядро запускает обёртка `xray-wrapper.sh`. Новое ядро проходит испытание: `-test` на реальном конфиге ноды, API-сокет Remnawave за 30 секунд, 60 секунд работы. Прошло: становится `good`, прежнее `good` становится `prev`. Не прошло: помечается `bad`, запускается следующее по цепочке **новое → good → prev → ядро из образа**.
- При остановке через `xrust-auto` ядро по умолчанию ждёт завершения активных соединений до 2 секунд. В RemnaNode 3.4.3 через 3 секунды `s6` принудительно завершает обёртку. Если задать `XRUST_DRAIN_TIMEOUT_SECS` явно, оставьте время на очистку `state/running`. Без обёртки ядро по умолчанию ждёт до 5 секунд.
- Ядро, упавшее уже после испытания, обёртка не подменяет: код выхода уходит наверх, перезапуск делает панель. Два падения `good` за час помечают его `bad`.

Параметры: `--find` (только показать найденные ноды), `--dry-run` (план и будущий override без изменений), `--status`, `--uninstall [--recreate] [--purge]`, `--compose`, `--restart no|now|ЧЧ:ММ --yes` (без вопросов), `--pin-tag`, `--pin-sha256`, `--repo`, `--check-every`, `--no-schedule`.

Подпись релиза: приватный ключ XRUST хранится только у владельца релиза вне репозитория; публичный ключ и его SPKI SHA-256 fingerprint закреплены в `deploy/xrust-auto/xrust-updater.sh` и `deploy/xrust-release-pub.pem`. Для выпуска артефакта:

```sh
sh deploy/sign-xrust-release.sh --tag v43 --key /secure/xrust-release.key dist/xrust-v43-linux-x86_64
```

Скрипт создаёт `<бинарник>.sha256` и `<бинарник>.sha256.sig`; оба файла вместе с бинарником загружаются в GitHub Release. Для проверки соответствия ключа можно задать `XRUST_RELEASE_PUBLIC_KEY=deploy/xrust-release-pub.pem`.

Что нужно знать:

- Чтобы обёртка подключилась, контейнер ноды один раз пересоздаётся (кратковременный разрыв). Это тоже подчиняется выбранному режиму перезапуска.
- Если в Config Profile ноды задан `geodata.core`, обёртка обходится: Node перенацеливает `rw-core` на скачанный файл. На ноде с этой схемой `geodata.core` быть не должно.
- Проверено на `remnawave/node` 3.4.3 и 3.4.6 (x86_64, systemd); вариант с cron, режим «сразу» на боевой ноде и `include:` у запущенной ноды в бою не проверялись.
- Файл `install.sh` собирается из `installer.in.sh` и трёх скриптов командой `sh build-installer.sh` в `deploy/xrust-auto/`: правьте исходники, а не `install.sh`.

## Лицензия

MPL-2.0 (`LICENSE`).
