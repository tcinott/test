# Детектор DDoS по данным Akvorado

`ddos_detect.py` раз в минуту (по cron) смотрит в ClickHouse Akvorado. Если трафик
на какой-то IP резко вырос по bit/s или по packets/s, скрипт шлёт уведомление
в Telegram и/или в вебхук (Slack, Mattermost и т. п.). Нужен только Python 3.8+,
внешних зависимостей нет.

## Как работает

1. **Текущее окно.** По таблице `flows` берётся окно `[now-180s, now-60s)`, по
   каждому `DstAddr` считаются bit/s, pps, число источников, доли UDP/TCP/ICMP,
   топ портов и интерфейсов входа. Окно сдвинуто на минуту назад, потому что флоу
   приходят с задержкой. Объёмы умножаются на `SamplingRate`.
2. **Норма.** Для IP, прошедших минимальные пороги, считается 95-й процентиль
   поминутных значений за предыдущий час.
3. **Правила:**
   - *абсолютное*: `bps ≥ --hard-bps` или `pps ≥ --hard-pps`;
   - *относительное*: `bps ≥ --min-bps` и `bps ≥ --factor × норма` (то же для pps).
     Минимальный порог отсекает «рост» с 10 до 100 кбит/с.
4. **Инциденты.** Состояние хранится в JSON. Уведомление уходит при начале атаки,
   затем раз в `--renotify` секунд (напоминание) и при окончании (аномалии нет
   `--clear-after` секунд). На время атаки норма замораживается, чтобы через час
   атака сама не «стала нормой».
5. **Самоконтроль.** Отдельное уведомление приходит, если в ClickHouse нет свежих
   флоу (`--max-data-age`) или ClickHouse недоступен три запуска подряд.

## 1. Доступ к ClickHouse

Скрипт ходит в HTTP-интерфейс ClickHouse (порт 8123). Если в docker-compose Akvorado
этот порт не проброшен на хост, есть два варианта:

- пробросить его только на localhost (`ports: ["127.0.0.1:8123:8123"]` в override-файле
  compose для сервиса `clickhouse`);
- запускать скрипт в контейнере в той же docker-сети и указать `--ch-url=http://clickhouse:8123`.

Лучше завести отдельного пользователя ClickHouse с профилем `readonly`: скрипт делает
только SELECT и не меняет настройки сессии.

## 2. Проверить схему и разметку интерфейсов

```bash
docker compose exec clickhouse clickhouse-client -q "DESCRIBE TABLE flows"
```

Нужны колонки `TimeReceived, SamplingRate, Bytes, Packets, SrcAddr, DstAddr, Proto,
SrcPort, DstPort, ExporterName, InIfName, InIfBoundary`. IP-адреса есть только в
основной таблице `flows`, в агрегированных `flows_1m0s` и т. п. их нет.

По умолчанию считается только трафик, входящий через **внешние** интерфейсы
(`InIfBoundary = 'external'`). Иначе один и тот же поток посчитается на каждом
маршрутизаторе по пути. Проверьте, что разметка есть:

```bash
docker compose exec clickhouse clickhouse-client -q "SELECT InIfBoundary, count() FROM flows WHERE TimeReceived > now() - 300 GROUP BY 1"
```

Если там только `undefined`, настройте классификаторы интерфейсов в Akvorado
(`ClassifyExternal()` / `ClassifyInternal()`) или задайте свой фильтр, например
`--where=ExporterName IN ('border1', 'border2') AND InIfName LIKE 'xe-0/0/%'`.

## 3. Подобрать пороги

```bash
./ddos_detect.py --report --top 30
```

Команда печатает текущий топ IP назначения с нормой, кратностью и профилем трафика.
Строки, на которые сработало бы правило, помечены `<-- ТРЕВОГА`. Посмотрите на отчёт
несколько дней в часы пик. Пороги поднимите так, чтобы легитимные пики не срабатывали.
Заведомо «тяжёлые» адреса (кэши CDN, бэкап-серверы, зеркала) уберите через `--exclude`.

Значения по умолчанию (`--min-bps 100M --min-pps 30k --factor 5 --hard-bps 1G
--hard-pps 200k`) — только отправная точка.

## 4. Установка

```bash
install -m 755 ddos_detect.py /usr/local/bin/ddos_detect.py
useradd -r -s /usr/sbin/nologin ddos
install -d -o ddos -m 750 /var/lib/ddos-detect
```

`/etc/ddos-detect.conf`: один параметр на строку, `#` — комментарий. Файл содержит
секреты, поэтому `chown ddos /etc/ddos-detect.conf; chmod 600 /etc/ddos-detect.conf`.

```
--ch-url=http://127.0.0.1:8123
--ch-user=ddos
--ch-password=...
--min-bps=200M
--min-pps=50k
--hard-bps=2G
--hard-pps=300k
--exclude=192.0.2.10, 198.51.100.0/28
--telegram-token=123456:ABC...
--telegram-chat=-1001234567890
```

`/etc/cron.d/ddos-detect`:

```
* * * * * ddos /usr/local/bin/ddos_detect.py @/etc/ddos-detect.conf 2>&1 | logger -t ddos-detect
```

Перед включением cron прогоните скрипт вручную: `ddos_detect.py @/etc/ddos-detect.conf --dry-run -v`.
Если предыдущий запуск ещё не закончился, новый просто пропускается.

## 5. Что важно на маршрутизаторах

- **Active timeout ≤ 60 с.** Длинный поток (например, UDP-флуд с одного порта на
  один порт) экспортируется только по active timeout. У Cisco по умолчанию это
  30 минут, и детектор увидит атаку с таким же опозданием.
- **Семплирование.** Все цифры — оценки (`× SamplingRate`), число источников
  занижено. Для объёмных атак этого достаточно.

## 6. Что можно развить

- **Carpet bombing.** Атака размазана по всей /24, и каждый адрес ниже порога.
  Добавьте второй проход с группировкой по префиксу (например, `IPv4CIDRToRange`
  или `cutIPv6`).
- **Длинная норма** (сутки, неделя, «тот же час неделю назад»). Заведите свою
  агрегированную таблицу по `DstAddr` с поминутной гранулярностью через
  materialized view на `flows`. Тогда запросы к норме станут дешёвыми. После
  обновлений Akvorado проверяйте, что MV на месте.
- **Автоматическая митигация.** RTBH или FlowSpec через ExaBGP/GoBGP. Обязательны
  белый список, лимиты и, на первых порах, подтверждение человеком.
