#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ddos_detect.py — детектор DDoS-аномалий по флоу из Akvorado (ClickHouse).

Рассчитан на запуск по cron раз в минуту. За один запуск:
  1. Берёт из таблицы flows последнее окно (по умолчанию 2 минуты, сдвинутое
     назад на задержку доставки флоу) и считает по каждому IP назначения
     bit/s, packets/s, число источников, доли протоколов, топ портов.
  2. Для IP, превысивших минимальные пороги, считает «норму» — 95-й процентиль
     поминутных значений за предыдущий час.
  3. Поднимает инцидент, если сработало абсолютное правило (выше жёсткого
     порога) или относительное (выше минимального порога и в N раз выше нормы).
  4. Шлёт уведомления о начале атаки, о её продолжении и об окончании.
     Состояние между запусками хранится в JSON-файле.

Нужен только Python 3.8+ (стандартная библиотека).

Как запускать: положите скрипт в любую папку, рядом создайте ddos_detect.conf
(образец — ddos_detect.conf.example) и добавьте в crontab (crontab -e):

  * * * * * /usr/bin/python3 /путь/к/ddos_detect.py >> /путь/к/ddos_detect.log 2>&1

Конфиг и файл состояния по умолчанию лежат рядом со скриптом.
"""

import argparse
import fcntl
import ipaddress
import json
import logging
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("ddos_detect")

# ---------------------------------------------------------------------------
# SQL
# ---------------------------------------------------------------------------
# Akvorado хранит семплированные значения: реальный объём = Bytes * SamplingRate.
# Адреса хранятся как IPv6, IPv4 — в виде ::ffff:a.b.c.d.
# __TABLE__ и __WHERE__ подставляются из настроек (это ваш конфиг, а не внешний
# ввод), всё остальное передаётся параметрами запроса ClickHouse.
DETECT_SQL = """
WITH
cur AS (
    SELECT
        DstAddr,
        sum(Bytes * SamplingRate) * 8 / {win:UInt32}      AS bps,
        sum(Packets * SamplingRate) / {win:UInt32}        AS pps,
        toUInt32(uniq(SrcAddr))                           AS src_ips,
        sumIf(Bytes * SamplingRate, Proto = 6)
            / greatest(sum(Bytes * SamplingRate), 1)      AS tcp_share,
        sumIf(Bytes * SamplingRate, Proto = 17)
            / greatest(sum(Bytes * SamplingRate), 1)      AS udp_share,
        sumIf(Bytes * SamplingRate, Proto IN (1, 58))
            / greatest(sum(Bytes * SamplingRate), 1)      AS icmp_share,
        topKWeighted(5)(SrcPort, Packets * SamplingRate)  AS top_src_ports,
        topKWeighted(5)(DstPort, Packets * SamplingRate)  AS top_dst_ports,
        topKWeighted(3)(concat(ExporterName, ' ', InIfName),
                        Bytes * SamplingRate)             AS top_ifaces
    FROM __TABLE__
    WHERE TimeReceived >= now() - {lag:UInt32} - {win:UInt32}
      AND TimeReceived <  now() - {lag:UInt32}
      AND (__WHERE__)
    GROUP BY DstAddr
    HAVING bps >= {floor_bps:Float64} OR pps >= {floor_pps:Float64}
    ORDER BY greatest(bps / {floor_bps:Float64}, pps / {floor_pps:Float64}) DESC
    LIMIT {limit:UInt32}
),
base AS (
    SELECT
        DstAddr,
        quantile(0.95)(m_bps)  AS base_bps,
        quantile(0.95)(m_pps)  AS base_pps,
        toUInt32(count())      AS base_minutes
    FROM (
        SELECT
            DstAddr,
            toStartOfMinute(TimeReceived)       AS m,
            sum(Bytes * SamplingRate) * 8 / 60  AS m_bps,
            sum(Packets * SamplingRate) / 60    AS m_pps
        FROM __TABLE__
        WHERE TimeReceived >= now() - {lag:UInt32} - {win:UInt32} - {base:UInt32}
          AND TimeReceived <  now() - {lag:UInt32} - {win:UInt32}
          AND (__WHERE__)
          AND DstAddr IN (SELECT DstAddr FROM cur)
        GROUP BY DstAddr, m
    )
    GROUP BY DstAddr
)
SELECT
    replaceRegexpOne(toString(DstAddr), '^::ffff:', '') AS dst,
    bps, pps, src_ips, tcp_share, udp_share, icmp_share,
    top_src_ports, top_dst_ports, top_ifaces,
    base_bps, base_pps, base_minutes
FROM cur
LEFT JOIN base USING (DstAddr)
ORDER BY greatest(bps / {floor_bps:Float64}, pps / {floor_pps:Float64}) DESC
FORMAT JSONEachRow
"""

# Проверка, что флоу вообще поступают: без этого детектор может молча ослепнуть.
FRESHNESS_SQL = """
SELECT toInt32(if(count() = 0, -1, dateDiff('second', max(TimeReceived), now()))) AS age
FROM __TABLE__
WHERE TimeReceived >= now() - 3600
FORMAT JSONEachRow
"""

# Порты источника, типичные для UDP-амплификации.
AMP_PORTS = {
    19: "chargen", 53: "DNS", 111: "portmap", 123: "NTP", 137: "NetBIOS",
    161: "SNMP", 389: "CLDAP", 520: "RIP", 1434: "MS-SQL", 1900: "SSDP",
    3283: "ARD", 3702: "WS-Discovery", 5353: "mDNS", 5683: "CoAP",
    10001: "Ubiquiti", 11211: "memcached", 37810: "DVR",
}


# ---------------------------------------------------------------------------
# Форматирование и разбор значений
# ---------------------------------------------------------------------------
_SUFFIXES = {"k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12}


def parse_rate(text):
    """'500M' -> 5e8, '50k' -> 5e4, '0' -> 0 (правило выключено)."""
    s = str(text).strip()
    mult = 1.0
    if s and s[-1].lower() in _SUFFIXES:
        mult = _SUFFIXES[s[-1].lower()]
        s = s[:-1]
    try:
        return float(s) * mult
    except ValueError:
        raise argparse.ArgumentTypeError(
            "не понимаю значение %r, примеры: 500M, 1.5G, 50k, 0" % text)


def fmt_si(value, unit):
    for div, prefix in ((1e12, "T"), (1e9, "G"), (1e6, "M"), (1e3, "k")):
        if abs(value) >= div:
            return "%.2f %s%s" % (value / div, prefix, unit)
    return "%.0f %s" % (value, unit)


def fmt_bps(v):
    return fmt_si(v, "bit/s")


def fmt_pps(v):
    return fmt_si(v, "pps")


def fmt_duration(seconds):
    seconds = int(seconds)
    if seconds < 60:
        return "%d с" % seconds
    minutes = seconds // 60
    if minutes < 60:
        return "%d мин" % minutes
    return "%d ч %02d мин" % (minutes // 60, minutes % 60)


def parse_networks(items):
    nets = []
    for item in items:
        for part in item.replace(",", " ").split():
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def is_excluded(ip, nets):
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


# ---------------------------------------------------------------------------
# ClickHouse
# ---------------------------------------------------------------------------
class ClickHouseError(Exception):
    pass


# К ClickHouse ходим напрямую, игнорируя HTTP(S)_PROXY из окружения.
_ch_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ch_query(args, sql, params):
    sql = sql.replace("__TABLE__", args.table).replace("__WHERE__", args.where)
    qs = {"database": args.ch_database}
    qs.update({"param_" + k: str(v) for k, v in params.items()})
    url = args.ch_url.rstrip("/") + "/?" + urllib.parse.urlencode(qs)
    req = urllib.request.Request(url, data=sql.encode("utf-8"), method="POST")
    req.add_header("X-ClickHouse-User", args.ch_user)
    if args.ch_password:
        req.add_header("X-ClickHouse-Key", args.ch_password)
    try:
        with _ch_opener.open(req, timeout=args.timeout) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        raise ClickHouseError(e.read().decode("utf-8", "replace").strip()) from None
    except (urllib.error.URLError, OSError) as e:
        raise ClickHouseError("нет связи с %s: %s" % (args.ch_url, e)) from None
    return [json.loads(line) for line in body.splitlines() if line.strip()]


def _floor(*values):
    active = [v for v in values if v > 0]
    return min(active) if active else 1e18


def query_candidates(args, floor_bps=None, floor_pps=None, limit=None):
    params = {
        "win": args.window,
        "lag": args.lag,
        "base": args.baseline,
        "floor_bps": floor_bps if floor_bps is not None else _floor(args.min_bps, args.hard_bps),
        "floor_pps": floor_pps if floor_pps is not None else _floor(args.min_pps, args.hard_pps),
        "limit": limit or args.limit,
    }
    return ch_query(args, DETECT_SQL, params)


# ---------------------------------------------------------------------------
# Логика обнаружения
# ---------------------------------------------------------------------------
def evaluate(row, args, incident=None):
    """Возвращает список причин тревоги (пустой — всё в норме).

    Для уже идущей атаки сравниваем с нормой, замороженной на момент её начала:
    иначе через час атака сама «станет нормой» и относительное правило отпустит.
    """
    base_bps = incident["base_bps"] if incident else row["base_bps"]
    base_pps = incident["base_pps"] if incident else row["base_pps"]
    reasons = []
    checks = (
        (row["bps"], base_bps, args.hard_bps, args.min_bps, fmt_bps),
        (row["pps"], base_pps, args.hard_pps, args.min_pps, fmt_pps),
    )
    for value, base, hard, floor, fmt in checks:
        if hard > 0 and value >= hard:
            reasons.append("%s ≥ порога %s" % (fmt(value), fmt(hard)))
        elif floor > 0 and value >= floor and value >= args.factor * base:
            if base > 0:
                reasons.append("%s — в %.0f раз выше нормы %s" % (fmt(value), value / base, fmt(base)))
            else:
                reasons.append("%s, а за предыдущие %s трафика на адрес не было"
                               % (fmt(value), fmt_duration(args.baseline)))
    return reasons


def avg_packet(row):
    return row["bps"] / 8 / row["pps"] if row["pps"] else 0.0


def classify(row):
    """Грубый профиль трафика по сигнатуре — подсказка дежурному, не вердикт."""
    src_ports = row.get("top_src_ports") or []
    if row["udp_share"] >= 0.7:
        amp = [AMP_PORTS[p] for p in src_ports[:3] if p in AMP_PORTS]
        if amp:
            return "UDP с портов %s — похоже на амплификацию" % ", ".join(amp)
        if src_ports and src_ports[0] == 0:
            return "UDP-фрагменты"
        return "UDP"
    if row["tcp_share"] >= 0.7:
        if 0 < avg_packet(row) < 100:
            return "TCP мелкими пакетами — похоже на SYN/ACK/RST-флуд"
        return "TCP"
    if row["icmp_share"] >= 0.5:
        return "ICMP"
    return "смешанный"


def describe(row, base_bps, base_pps):
    return "\n".join([
        "Профиль трафика: %s" % classify(row),
        "Сейчас: %s, %s; норма (p95): %s, %s" % (
            fmt_bps(row["bps"]), fmt_pps(row["pps"]), fmt_bps(base_bps), fmt_pps(base_pps)),
        "Протоколы по объёму: UDP %.0f%%, TCP %.0f%%, ICMP %.0f%%" % (
            row["udp_share"] * 100, row["tcp_share"] * 100, row["icmp_share"] * 100),
        "Источников: ~%d IP (по семплированным данным), средний пакет %.0f байт" % (
            row["src_ips"], avg_packet(row)),
        "Топ портов источника: %s; назначения: %s" % (
            ", ".join(map(str, row["top_src_ports"])) or "-",
            ", ".join(map(str, row["top_dst_ports"])) or "-"),
        "Входит через: %s" % (", ".join(row["top_ifaces"]) or "-"),
    ])


# ---------------------------------------------------------------------------
# Уведомления
# ---------------------------------------------------------------------------
class Notifier:
    def __init__(self, args):
        self.args = args
        self.channels = []
        if args.telegram_token and args.telegram_chat:
            self.channels.append(("telegram", self._telegram))
        if args.webhook_url:
            self.channels.append(("webhook", self._webhook))

    def send(self, text):
        """True, если сообщение ушло хотя бы в один канал (или каналов нет)."""
        log.warning("%s", text.replace("\n", " | "))
        if self.args.dry_run or not self.channels:
            return True
        ok = False
        for name, func in self.channels:
            try:
                func(text)
                ok = True
            except Exception as e:  # noqa: BLE001 — уведомление не должно ронять детектор
                log.error("не удалось отправить уведомление через %s: %s", name, e)
        return ok

    @staticmethod
    def _post_json(url, payload):
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()

    def _telegram(self, text):
        self._post_json(
            "https://api.telegram.org/bot%s/sendMessage" % self.args.telegram_token,
            {"chat_id": self.args.telegram_chat, "text": text, "disable_web_page_preview": True})

    def _webhook(self, text):
        # Формат {"text": ...} понимают Slack, Mattermost, Rocket.Chat и многие другие.
        self._post_json(self.args.webhook_url, {"text": text})


# ---------------------------------------------------------------------------
# Состояние
# ---------------------------------------------------------------------------
def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except (ValueError, OSError) as e:
        log.error("файл состояния %s не читается (%s), начинаю с чистого листа", path, e)
        return {}


def save_state(path, state):
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".ddos-state-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def health_flag(state, notifier, key, bad, bad_msg, good_msg):
    """Одно уведомление при поломке и одно при восстановлении."""
    if bad and not state.get(key):
        if notifier.send(bad_msg):
            state[key] = True
    elif not bad and state.get(key):
        notifier.send(good_msg)
        state[key] = False


def process(args, rows, state, notifier, now):
    incidents = state.setdefault("incidents", {})
    active = set()

    for row in rows:
        ip = row["dst"]
        if is_excluded(ip, args.exclude_nets):
            continue
        inc = incidents.get(ip)
        reasons = evaluate(row, args, inc)
        if not reasons:
            continue
        active.add(ip)
        if inc is None:
            inc = incidents[ip] = {
                "started": now, "announced": False, "notified_at": 0,
                "base_bps": row["base_bps"], "base_pps": row["base_pps"],
                "peak_bps": 0.0, "peak_pps": 0.0,
            }
        inc["last_seen"] = now
        inc["peak_bps"] = max(inc["peak_bps"], row["bps"])
        inc["peak_pps"] = max(inc["peak_pps"], row["pps"])
        inc["kind"] = classify(row)

        if not inc["announced"]:
            title = "🔴 DDoS на %s: начало атаки" % ip
        elif args.renotify > 0 and now - inc["notified_at"] >= args.renotify:
            title = "🟠 DDoS на %s: атака продолжается %s" % (ip, fmt_duration(now - inc["started"]))
        else:
            continue
        text = "%s\nПричина: %s\n%s" % (
            title, "; ".join(reasons), describe(row, inc["base_bps"], inc["base_pps"]))
        if notifier.send(text):
            inc["announced"] = True
            inc["notified_at"] = now

    for ip, inc in list(incidents.items()):
        if ip in active or now - inc.get("last_seen", now) < args.clear_after:
            continue
        if inc["announced"]:
            notifier.send(
                "🟢 DDoS на %s: атака закончилась\nДлительность: ~%s, пик: %s, %s\nПрофиль: %s" % (
                    ip, fmt_duration(inc["last_seen"] - inc["started"] + args.window),
                    fmt_bps(inc["peak_bps"]), fmt_pps(inc["peak_pps"]), inc.get("kind", "-")))
        del incidents[ip]

    log.debug("кандидатов: %d, аномалий сейчас: %d, открытых инцидентов: %d",
              len(rows), len(active), len(incidents))


# ---------------------------------------------------------------------------
# Режим отчёта (для подбора порогов)
# ---------------------------------------------------------------------------
def report(args):
    rows = query_candidates(args, floor_bps=1.0, floor_pps=1.0, limit=args.top)
    if not rows:
        print("Нет данных за окно. Проверьте where в конфиге (размечен ли InIfBoundary "
              "в Akvorado?), table и что флоу поступают.")
        return 0
    print("Конфиг: %s" % (args.config or "не найден, значения по умолчанию"))
    print("Окно %d с, сдвиг %d с, норма — p95 поминутных значений за %s до окна\n" % (
        args.window, args.lag, fmt_duration(args.baseline)))
    print("%-39s %15s %15s %6s %13s %13s %6s %7s %6s  %s" % (
        "IP назначения", "bit/s", "норма bit/s", "x", "pps", "норма pps", "x", "src IP", "пакет", "профиль"))

    def ratio(v, b):
        return "%.1f" % (v / b) if b > 0 else "нов."

    for r in rows:
        flag = "  <-- ТРЕВОГА" if (not is_excluded(r["dst"], args.exclude_nets)
                                    and evaluate(r, args)) else ""
        print("%-39s %15s %15s %6s %13s %13s %6s %7d %6.0f  %s%s" % (
            r["dst"], fmt_bps(r["bps"]), fmt_bps(r["base_bps"]), ratio(r["bps"], r["base_bps"]),
            fmt_pps(r["pps"]), fmt_pps(r["base_pps"]), ratio(r["pps"], r["base_pps"]),
            r["src_ips"], avg_packet(r), classify(r), flag))
    return 0


# ---------------------------------------------------------------------------
# Настройки: конфиг-файл + командная строка
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
DEFAULT_CONFIG = os.path.join(SCRIPT_DIR, "ddos_detect.conf")

_TRUE = {"1", "true", "yes", "on", "да"}
_FALSE = {"0", "false", "no", "off", "нет", ""}


def read_config(path):
    """Файл вида «ключ = значение»; строки, начинающиеся с #, — комментарии."""
    values = {}
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if "=" not in line:
                raise ValueError("строка %d: ожидается «ключ = значение»" % n)
            key, value = (part.strip() for part in line.split("=", 1))
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            values[key.lower().replace("-", "_")] = (value, n)
    return values


def apply_config(parser, path):
    """Значения из конфига становятся умолчаниями, командная строка их перекрывает."""
    try:
        values = read_config(path)
    except (OSError, ValueError) as e:
        parser.error("конфиг %s: %s" % (path, e))
    actions = {a.dest: a for a in parser._actions if a.dest not in ("help", "config")}
    defaults = {}
    for key, (value, n) in values.items():
        action = actions.get(key)
        if action is None:
            parser.error("конфиг %s, строка %d: неизвестный параметр «%s»" % (path, n, key))
        if isinstance(action, argparse._StoreTrueAction):
            if value.lower() not in _TRUE | _FALSE:
                parser.error("конфиг %s, строка %d: для «%s» нужно yes или no" % (path, n, key))
            defaults[key] = value.lower() in _TRUE
        elif isinstance(action, argparse._AppendAction):
            defaults[key] = [value]
        else:
            defaults[key] = value  # строку argparse сам приведёт к нужному типу
    parser.set_defaults(**defaults)


def parse_args(argv=None):
    env = os.environ.get
    p = argparse.ArgumentParser(
        description="Детектор DDoS-аномалий по данным Akvorado в ClickHouse.",
        epilog="Настройки читаются из ddos_detect.conf рядом со скриптом (или из --config), "
               "ключи — имена параметров без «--», например min_bps = 200M. Командная строка "
               "главнее конфига. Скорости принимают суффиксы k, M, G, T.")
    p.add_argument("--config", help="файл настроек, по умолчанию %s" % DEFAULT_CONFIG)

    g = p.add_argument_group("ClickHouse")
    g.add_argument("--ch-url", default=env("CH_URL", "http://127.0.0.1:8123"),
                   help="HTTP-интерфейс ClickHouse (env CH_URL), по умолчанию %(default)s")
    g.add_argument("--ch-user", default=env("CH_USER", "default"), help="env CH_USER")
    g.add_argument("--ch-password", default=env("CH_PASSWORD", ""), help="env CH_PASSWORD")
    g.add_argument("--ch-database", default=env("CH_DATABASE", "default"), help="env CH_DATABASE")
    g.add_argument("--table", default="flows", help="таблица с сырыми флоу, по умолчанию %(default)s")
    g.add_argument("--where", default="InIfBoundary = 'external'",
                   help="SQL-фильтр флоу; по умолчанию только трафик, входящий через внешние "
                        "интерфейсы, чтобы не считать поток дважды на каждом маршрутизаторе")
    g.add_argument("--timeout", type=float, default=30, help="таймаут запроса, с")

    g = p.add_argument_group("Окна (секунды)")
    g.add_argument("--window", type=int, default=120, help="длина анализируемого окна (%(default)s)")
    g.add_argument("--lag", type=int, default=60,
                   help="сдвиг окна назад на задержку экспорта флоу (%(default)s)")
    g.add_argument("--baseline", type=int, default=3600,
                   help="за какой период до окна считать норму (%(default)s)")

    g = p.add_argument_group("Пороги")
    g.add_argument("--min-bps", type=parse_rate, default="100M",
                   help="относительное правило: не тревожить ниже этого (%(default)s)")
    g.add_argument("--min-pps", type=parse_rate, default="30k", help="то же для pps (%(default)s)")
    g.add_argument("--factor", type=float, default=5.0,
                   help="во сколько раз выше нормы считать аномалией (%(default)s)")
    g.add_argument("--hard-bps", type=parse_rate, default="1G",
                   help="абсолютный порог bit/s на один IP, 0 — выкл. (%(default)s)")
    g.add_argument("--hard-pps", type=parse_rate, default="200k",
                   help="абсолютный порог pps на один IP, 0 — выкл. (%(default)s)")
    g.add_argument("--exclude", action="append", default=[],
                   help="IP или подсети, которые не проверять (через запятую, можно повторять)")
    g.add_argument("--limit", type=int, default=50, help="сколько кандидатов проверять за запуск")

    g = p.add_argument_group("Инциденты и уведомления")
    g.add_argument("--state-file", default=env("DDOS_STATE_FILE", "ddos_detect.state.json"),
                   help="файл состояния; относительный путь — от папки скрипта (%(default)s)")
    g.add_argument("--clear-after", type=int, default=300,
                   help="через сколько секунд без аномалии считать атаку закончившейся (%(default)s)")
    g.add_argument("--renotify", type=int, default=900,
                   help="как часто напоминать об идущей атаке, с; 0 — не напоминать (%(default)s)")
    g.add_argument("--max-data-age", type=int, default=600,
                   help="тревога, если свежих флоу нет дольше стольких секунд (%(default)s)")
    g.add_argument("--telegram-token", default=env("TG_TOKEN", ""), help="env TG_TOKEN")
    g.add_argument("--telegram-chat", default=env("TG_CHAT_ID", ""), help="env TG_CHAT_ID")
    g.add_argument("--webhook-url", default=env("WEBHOOK_URL", ""),
                   help="Slack/Mattermost-совместимый вебхук (env WEBHOOK_URL)")

    g = p.add_argument_group("Режимы")
    g.add_argument("--report", action="store_true",
                   help="показать топ IP назначения с нормой и выйти (для подбора порогов)")
    g.add_argument("--top", type=int, default=20, help="сколько строк в --report (%(default)s)")
    g.add_argument("--dry-run", action="store_true",
                   help="ничего не отправлять и не сохранять состояние, только лог")
    g.add_argument("-v", "--verbose", action="store_true", help="подробный лог")

    # Сначала узнаём, какой конфиг читать, потом разбираем всё остальное.
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config")
    config = pre.parse_known_args(argv)[0].config
    if config is None and os.path.exists(DEFAULT_CONFIG):
        config = DEFAULT_CONFIG
    if config is not None:
        apply_config(p, config)

    args = p.parse_args(argv)
    args.config = config
    if not os.path.isabs(args.state_file):
        args.state_file = os.path.join(SCRIPT_DIR, args.state_file)
    try:
        args.exclude_nets = parse_networks(args.exclude)
    except ValueError as e:
        p.error("exclude: %s" % e)
    return args


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    if args.report:
        try:
            return report(args)
        except ClickHouseError as e:
            log.error("ошибка ClickHouse: %s", e)
            return 2

    os.makedirs(os.path.dirname(os.path.abspath(args.state_file)), exist_ok=True)
    lock = open(args.state_file + ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.warning("предыдущий запуск ещё не завершился, пропускаю")
        return 0

    state = load_state(args.state_file)
    notifier = Notifier(args)
    now = time.time()
    rc = 0
    try:
        age = ch_query(args, FRESHNESS_SQL, {})[0]["age"]
        rows = query_candidates(args)
    except ClickHouseError as e:
        log.error("ошибка ClickHouse: %s", e)
        state["ch_failures"] = state.get("ch_failures", 0) + 1
        health_flag(state, notifier, "ch_down", state["ch_failures"] >= 3,
                    "⚠️ Детектор DDoS не может выполнить запрос к ClickHouse "
                    "несколько запусков подряд: %s" % str(e)[:300],
                    "✅ Детектор DDoS снова работает с ClickHouse")
        rc = 2
    else:
        state["ch_failures"] = 0
        health_flag(state, notifier, "ch_down", False, "",
                    "✅ Детектор DDoS снова работает с ClickHouse")
        health_flag(state, notifier, "data_stale", age < 0 or age > args.max_data_age,
                    "⚠️ В ClickHouse нет свежих флоу (последние %s), детектор DDoS слепой"
                    % ("больше часа назад" if age < 0 else "%s назад" % fmt_duration(age)),
                    "✅ Флоу снова поступают в ClickHouse")
        process(args, rows, state, notifier, now)

    if not args.dry_run:
        save_state(args.state_file, state)
    return rc


if __name__ == "__main__":
    sys.exit(main())
