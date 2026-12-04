# vpn-monitor

Внешний мониторинг VPN-инфраструктуры (Jade / JadeOut2) из GitHub Actions.
Работает с «чистой» внешней сети, не зависит от домашнего ПК и самих серверов.

## Что проверяет (каждые 10 минут)

| Проверка | Что значит |
|---|---|
| `panel` | панель Marzban `https://qq.qqwrd.com:8443/` отвечает |
| `web` | веб-страница `https://qq.qqwrd.com/` отвечает |
| `subscription` | подписка отдаётся (HTTP 200, непустая) |
| `healthz` | здоровье Jade: порты 443/8443/51820/51821, conntrack < 80%, память/диск, handshake wg1 |
| `e2e_trojan` | реальная цепочка: xray-клиент → Trojan → exit IP == 45.15.178.27 |

## Алерты
- **Telegram** (Q_1 Log) — только при смене состояния (сбой / восстановление), без спама.
- **GitHub Issue** с меткой `incident` — открывается при первом сбое, закрывается при восстановлении. Это журнал инцидентов.

## Secrets (Settings → Secrets and variables → Actions)
- `TELEGRAM_TOKEN` — токен бота
- `TELEGRAM_CHAT` — ID канала логов
- `Q1_SUB_URL` — ссылка подписки q_1
- `HEALTH_URL` — `https://qq.qqwrd.com/<health_secret>/healthz`
- `TROJAN_URL` — `trojan://...@qq.qqwrd.com:443?...`

Порог conntrack (80%), память (100 MB), диск (500 MB), handshake wg1 (600 s) — в `monitor.py` (`check_health`).

## Healthchecks (dead-man для домашних задач)
Внешний монитор (Actions) проверяет сервис. Чтобы ловить «умер сам 211», домашние задачи пингуют Healthchecks.io:
- создать два чека (период 1h, grace 30m) и алерт в Q_1 Log:
  - `vpn-check` → сохранить ping URL в `/opt/subcheck/healthcheck_url` на 211
  - `devwatch` → сохранить ping URL в `/opt/devwatch/healthcheck_url` на 211
- если URL-файла нет — пинг no-op (ничего не ломается)
- если пинг не пришёл вовремя → Healthchecks шлёт алерт (211 завис/выключен)

## 211 — основной монитор + многоканальная доставка
- `check.py` (час) и `devwatch` (час) на 192.168.0.211 шлют отчёты через `/opt/subcheck/notify.py`.
- Порядок каналов: **Q1-туннель → GitHub-релей (`relay.yml`) → stulbia egress → direct**.
- Если VPN/Q1 лёг, алерт уходит через GitHub (или другой живой канал) — не теряется.
- Токен для `repository_dispatch`: `/opt/subcheck/gh_token` (600).
- GitHub `monitor.yml` остаётся как бонусная внешняя проверка (best-effort), не как планировщик.

## /healthz на Jade
- `wgpage_app.py`, systemd `wgpage.service`, секрет — `/opt/wgpage/health_secret`
- отдаёт JSON: uptime, load, mem, disk, conntrack count/max, порты (tcp 443/8443, udp 51820/51821), handshake wg1, текущий hop
- URL: `https://qq.qqwrd.com/<secret>/healthz` (секрет в GitHub Secrets как `HEALTH_URL`)


## Ручной запуск
```
gh workflow run monitor.yml
gh run watch
```
Или локально: `pip install requests && TELEGRAM_TOKEN= ... HEALTH_URL= ... TROJAN_URL= ... python monitor.py healthz e2e_trojan`
