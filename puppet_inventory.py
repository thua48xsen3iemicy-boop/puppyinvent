#!/usr/bin/env python3
"""Просмотр фактов Puppet Server. Требуется только Python 3."""

import argparse
import fcntl
import json
import logging
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Event, Thread
from urllib.parse import urlsplit
from uuid import uuid4

BIND_ADDRESS = "10.5.10.2"
DEFAULT_FACTS = Path("/opt/puppetlabs/server/data/puppetserver/server_data/facts")
POLL_SECONDS = 15
MFP = re.compile(r"\b(?:mfp|mfc|dcp|mf[\s-]*\d{2,}[a-z0-9]*|all[-_ ]in[-_ ]one|aio|мфу)\b", re.I)
NON_DISK = re.compile(r"^(?:sr|loop|ram|zram|dm-|md|fd)\d+$")


def mapping(value):
    return value if isinstance(value, dict) else {}


def clean(value):
    return value.strip() if isinstance(value, str) else ""


def lines(value):
    values = value.splitlines() if isinstance(value, str) else value
    return [line.strip() for line in values if clean(line)] if isinstance(values, list) else []


def memory_label(memory):
    size = memory.get("total_bytes")
    if type(size) is int and size > 0:
        return f"{size / 1024**3:.1f}".rstrip("0").rstrip(".") + " ГиБ"
    return clean(memory.get("total"))


def read_disks(facts):
    disks = []
    for name, raw in mapping(facts.get("disks")).items():
        if NON_DISK.fullmatch(name.removeprefix("/dev/")) or not isinstance(raw, dict):
            continue
        kind = clean(raw.get("type")).lower()
        model = clean(raw.get("model")) or clean(raw.get("product"))
        size = clean(raw.get("size"))
        if not size and type(raw.get("size_bytes")) is int:
            size = f"{raw['size_bytes'] / 1024**3:.1f} ГиБ"
        disks.append({"name": name, "type": kind.upper() if kind in {"ssd", "hdd"} else "",
                      "model": model, "size": size})
    return disks


def read_printers(inventory):
    rows = inventory.get("printers")
    if not isinstance(rows, list):
        # Поддержка первоначального внешнего факта с многострочным текстом.
        rows = []
        for line in lines(inventory.get("printers")):
            match = re.fullmatch(r"(.+?)\s+\[([^\]]+)\]\s*(.*)", line)
            if match:
                queue, backend, model = match.groups()
                rows.append({"queue": queue, "backend": backend, "model": model})

    printers = []
    for row in rows:
        raw = mapping(row)
        queue, model, backend = (clean(raw.get(key)) for key in ("queue", "model", "backend"))
        if not queue:
            continue
        model = "" if model == "-" else model
        backend = backend.lower()
        connection = clean(raw.get("connection")) or "unknown"
        if connection == "usb" or backend == "usb":
            continue
        if connection == "unknown":
            if backend in {"hp", "hpfax"}:
                # Early facts cannot distinguish local HPLIP queues from network ones.
                continue
            if backend in {"socket", "ipp", "ipps", "lpd", "http", "https", "smb"}:
                connection = "network"
            elif backend == "dnssd":
                connection = "discovery"
        reachable = raw.get("reachable")
        printers.append({"queue": queue, "model": model, "backend": backend,
                         "model_source": clean(raw.get("model_source")), "connection": connection,
                         "host": clean(raw.get("host")), "port": raw.get("port"),
                         "reachable": reachable if type(reachable) is bool else None})
    for model in lines(inventory.get("usb_printers")):
        printers.append({"queue": "", "model": model, "backend": "usb", "connection": "usb"})
    for item in printers:
        label = f"{item['queue']} {item['model']}".replace("_", " ")
        item["mfp"] = bool(MFP.search(label))
    return printers


def read_inventory(directory):
    nodes, skipped = [], 0
    for path in sorted(directory.iterdir()):
        if path.suffix != ".json" or path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open(encoding="utf-8") as handle:
                original_stat = os.fstat(handle.fileno())
                document = json.load(handle)
                file_stat = os.fstat(handle.fileno())
                if original_stat.st_mtime_ns != file_stat.st_mtime_ns:
                    raise ValueError("файл обновился во время чтения")
            if not isinstance(document, dict) or not isinstance(document.get("values"), dict):
                raise ValueError("ожидался объект values")
        except (OSError, ValueError, RecursionError):
            skipped += 1
            continue

        facts = document["values"]
        processors = mapping(facts.get("processors"))
        hardware = mapping(facts.get("hardware_inventory"))
        printers = read_printers(hardware)
        printer_status = clean(hardware.get("cups_status"))
        if not printer_status:
            if "printers" not in hardware:
                printer_status = "missing"
            elif clean(hardware.get("printers")) in {"CUPS query failed", "lpstat unavailable or query failed"}:
                printer_status = "unavailable"
            else:
                printer_status = "ok"

        memory = mapping(mapping(facts.get("memory")).get("system"))
        ram_bytes = memory.get("total_bytes")
        nodes.append({
            "name": path.stem,
            "workstation_user": mapping(facts.get("workstation_user")),
            "cpu": list(dict.fromkeys(lines(processors.get("models")))),
            "threads": processors.get("count") if type(processors.get("count")) is int else None,
            "ram": memory_label(memory),
            "ram_bytes": ram_bytes if type(ram_bytes) is int else None,
            "disks": read_disks(facts),
            "printers": printers,
            "printer_status": printer_status,
            "monitors": lines(hardware.get("monitors")),
            "gpu": lines(hardware.get("gpu")),
            "usb": lines(hardware.get("usb")),
            "virtual": facts.get("is_virtual") is True,
            "updated": datetime.fromtimestamp(file_stat.st_mtime, timezone.utc).isoformat(timespec="seconds"),
            "modified_ns": file_stat.st_mtime_ns,
        })
    return {"nodes": nodes, "skipped": skipped}


class RamState:
    def __init__(self, path):
        self.path = path
        self.lock_path = path.with_name(path.name + ".lock")

    def read(self):
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        if mapping(document).get("version") != 1 or not isinstance(document.get("nodes"), dict):
            raise ValueError("неизвестный формат файла состояния ОЗУ")
        return document["nodes"]

    def write(self, states):
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent,
                                prefix="." + self.path.name + ".", delete=False) as output:
            temporary = Path(output.name)
            try:
                json.dump({"version": 1, "nodes": states}, output, ensure_ascii=False)
                output.flush()
                os.fsync(output.fileno())
                os.replace(temporary, self.path)
            finally:
                temporary.unlink(missing_ok=True)

    def observe(self, nodes):
        with self.lock_path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            states = self.read()
            changed = False
            for node in nodes:
                size = node["ram_bytes"]
                if size is None or size <= 0:
                    continue
                previous = states.get(node["name"])
                stamp = node["modified_ns"]
                if previous and stamp <= previous["modified_ns"]:
                    continue
                alert = previous.get("alert") if previous else None
                if previous and size < previous["ram_bytes"]:
                    alert = {
                        "id": uuid4().hex,
                        "before": alert["before"] if alert else previous["ram_bytes"],
                        "lowest": min(size, alert["lowest"]) if alert else size,
                        "detected": node["updated"],
                    }
                states[node["name"]] = {"ram_bytes": size, "modified_ns": stamp, "alert": alert}
                changed = True
            if changed:
                self.write(states)
            return states

    def acknowledge(self, alert_id):
        with self.lock_path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            states = self.read()
            for state in states.values():
                if state["alert"] and state["alert"]["id"] == alert_id:
                    state["alert"] = None
                    self.write(states)
                    return True
            return False


def watch_ram(directory, history, stop):
    while not stop.wait(POLL_SECONDS):
        try:
            history.observe(read_inventory(directory)["nodes"])
        except (OSError, ValueError) as error:
            logging.error("Не удалось проверить изменения ОЗУ: %s", error)


PAGE = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Инвентаризация Puppet</title>
<style>
:root{color-scheme:dark;--bg:#101619;--panel:#182125;--line:#2d3a3e;--text:#edf3f3;--muted:#b4c2c4;--accent:#8ef0c3}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:1580px;margin:auto;padding:clamp(16px,4vw,52px)}
h1{font-size:clamp(1.75rem,4vw,2.7rem);line-height:1.1;margin:0 0 1.25rem;letter-spacing:-.04em}
.filters{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;align-items:end}
label{min-width:0;font-size:.84rem;font-weight:600;color:var(--muted)}
input,select,button{font:inherit}
input,select,.reset{display:block;width:100%;margin-top:4px;border:1px solid var(--line);background:var(--panel);color:var(--text);border-radius:8px;padding:9px 11px;min-height:42px}
button{cursor:pointer}
button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.stats{display:flex;gap:12px 22px;flex-wrap:wrap;margin:19px 0 10px;color:var(--muted);font-size:.88rem}
.alerts{margin:0 0 18px;padding:12px 16px;border:1px solid #826436;border-radius:10px;background:#2a241b}
.alerts h2{color:#ffd484;font-size:1rem;margin:0 0 6px}
.alerts ul{list-style:none;padding:0;margin:0}
.alerts li{display:flex;gap:8px 14px;align-items:center;flex-wrap:wrap;padding:5px 0}
.alerts li+li{border-top:1px solid #55452c}
.ack{background:#393021;color:#fff4d9;border:1px solid #826436;border-radius:6px;padding:4px 10px}
.ram-alert{color:#ffd484;font-size:.85rem;font-weight:700}
.scroll{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
table{border-collapse:collapse;width:100%;min-width:1020px;text-align:left}
th,td{padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.81rem;color:var(--muted);background:#202b2f;white-space:nowrap}
th button{padding:0;border:0;background:none;color:inherit;font-weight:700}
th[aria-sort=ascending] button::after{content:" ↑"}
th[aria-sort=descending] button::after{content:" ↓"}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:#1c282c}
td:first-child{font-weight:650;white-space:nowrap;color:var(--accent)}
.workstation-user{white-space:normal;overflow-wrap:anywhere;max-width:16rem;margin-top:4px;color:var(--text);font-weight:400}
td:nth-child(3),td:nth-child(8){white-space:nowrap}
td:nth-child(2),td:nth-child(4),td:nth-child(5){min-width:150px;overflow-wrap:anywhere}
.item+.item{margin-top:6px}
.muted{color:var(--muted);font-size:.84rem}
.tag{display:inline-block;color:var(--accent);font-size:.76rem;font-weight:700;margin-right:5px}
details{min-width:80px}
details[open]{min-width:180px}
summary{cursor:pointer;color:var(--accent)}
details p{margin:.6em 0 .2em}
details ul{margin:0;padding-left:1.2em;overflow-wrap:anywhere}
.empty{padding:25px;text-align:center;color:var(--muted)}
@media(max-width:1050px){.filters{grid-template-columns:repeat(3,minmax(0,1fr))}.search{grid-column:span 2}}
@media(max-width:580px){.filters{grid-template-columns:repeat(2,minmax(0,1fr))}.search{grid-column:1/-1}}
#rooms{margin-top:14px}
#rooms textarea{display:block;width:100%;max-width:32rem;background:var(--panel);color:var(--text);font:inherit;border:1px solid var(--line);border-radius:8px;padding:9px}
#rooms button{width:auto;display:inline-block;margin-right:10px}
.teacher{color:#ffd484}
</style>
</head>
<body>
<main>
<h1>Инвентаризация Puppet</h1>
<section class="alerts" id="ramAlerts" aria-labelledby="ramHeading" hidden>
  <h2 id="ramHeading">Уменьшение ОЗУ</h2>
  <div id="ramReadOnly" class="muted" hidden></div>
  <ul id="ramAlertList"></ul>
</section>
<p id="ackStatus" role="status" class="muted" hidden></p>
<div class="filters">
  <label class="search">Поиск по всем полям<input id="query" type="search" placeholder="Например, i5-8500, Samsung или МФУ" autocomplete="off"></label>
  <label>Категория<select id="category">
    <option value="">Все компьютеры</option>
    <option value="staff">Сотрудники</option>
    <option value="academic">Студенты и преподаватели</option>
    <option value="student">Студенты</option>
    <option value="teacher">Преподаватели</option>
  </select></label>
  <label>Кабинет<select id="room"><option value="">Все кабинеты</option></select></label>
  <label>Модель CPU<select id="cpu"><option value="">Все модели</option></select></label>
  <label>Диск<select id="disk"><option value="">Все типы</option><option>SSD</option><option>HDD</option><option value="unknown">Тип неизвестен</option></select></label>
  <label>Модель диска<select id="diskModel"><option value="">Все модели</option></select></label>
  <label>Подключение<select id="connection"><option value="">Все подключения</option><option value="network">Сетевое</option><option value="usb">Локальное USB</option><option value="local">Локальная служба / порт</option><option value="discovery">Обнаружение DNS-SD</option><option value="virtual">Виртуальное</option><option value="unknown">Не определено</option></select></label>
  <label>Доступность сетевых принтеров<select id="availability"><option value="">Все</option><option value="up">Доступные</option><option value="down">Недоступные</option><option value="unknown">Доступность неизвестна</option></select></label>
  <label>Принтеры и МФУ<select id="printer"><option value="">Все узлы</option><option value="any">Есть принтер</option><option value="mfp">Есть распознанное МФУ</option><option value="none">Нет очередей и USB-принтеров</option><option value="missing">Нет данных</option></select></label>
  <label>Модель принтера / МФУ<select id="printerModel"><option value="">Все модели</option></select></label>
  <label>Модель монитора<select id="monitorModel"><option value="">Все модели</option></select></label>
  <button id="reset" class="reset" type="button">Сбросить</button>
</div>
<details id="rooms">
  <summary>Настроить учебные кабинеты</summary>
  <p class="muted">По одному коду на строку. После пробела можно добавить название. Список хранится в этом браузере.</p>
  <p class="muted">Для K33 компьютеры K33-1, K33-2 и далее относятся к студентам. Суффикс -T всегда означает преподавателя. Остальные компьютеры относятся к сотрудникам.</p>
  <label>Коды и названия<textarea id="roomList" rows="4" placeholder="K33 Кабинет 3&#10;K44 Кабинет 4"></textarea></label>
  <button type="button" id="saveRooms" class="reset">Применить</button>
  <span id="roomStatus" role="status"></span>
</details>
<div class="stats" role="status">
  <span id="count"></span>
  <span id="monitorCount"></span>
  <span id="diskCount"></span>
  <span id="printerCount" title="Очереди CUPS без USB и физически подключённые USB-принтеры."></span>
  <span id="gpuCount"></span>
  <span id="usbCount"></span>
  <span id="skipped"></span>
</div>
<div class="scroll" tabindex="0" aria-label="Таблица устройств">
  <table>
    <thead><tr>
      <th aria-sort="ascending"><button type="button" data-sort="name">Узел</button></th>
      <th><button type="button" data-sort="cpu">CPU</button></th>
      <th><button type="button" data-sort="ram">ОЗУ</button></th>
      <th>Диски</th><th>Принтеры и МФУ</th><th>Мониторы</th><th>GPU и USB</th>
      <th><button type="button" data-sort="updated">Обновлено</button></th>
    </tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <p id="empty" class="empty" hidden></p>
</div>
<noscript>Для поиска и просмотра таблицы включите JavaScript.</noscript>
</main>
<script id="inventory" type="application/json">__INVENTORY__</script>
<script>
"use strict";
const element = id => document.getElementById(id);
const {nodes, skipped, ramAlerts, acknowledgement} = JSON.parse(element("inventory").textContent);
const pendingRam = new Map(ramAlerts.map(alert => [alert.node, alert]));
const printerStates = {
  up:["🟢", "TCP-соединение установлено. Готовность к печати не проверялась"],
  down:["🔴", "Не удалось установить TCP-соединение"],
  unknown:["⚪", "Доступность неизвестна"],
  usb:["🔵", "Обнаружено физическое USB-устройство"]
};
const connectionNames = {
  usb:"Локальное USB", network:"Сетевое", local:"Локальная служба / порт",
  discovery:"Обнаружение DNS-SD", virtual:"Виртуальное", unknown:"Не определено"
};
const dateFormat = new Intl.DateTimeFormat("ru", {dateStyle:"short", timeStyle:"short"});
const collator = new Intl.Collator("ru", {numeric:true, sensitivity:"base"});
const normalize = value => String(value ?? "").toLowerCase().replace(/ё/g,"е");
const controls = ["query","cpu","disk","connection","printer","diskModel","printerModel","monitorModel","category","room","availability"].map(element);
const [query, cpu, disk, connection, printer, diskModel, printerModel, monitorModel, category, room, availability] = controls;

const roomKey = "puppyinvent.rooms.v1";
const roomList = element("roomList");
const roomStatus = element("roomStatus");
const roles = {teacher:"Преподаватель", student:"Студент", staff:"Сотрудник"};

function applyRooms() {
  const rooms = new Map();
  for (const line of roomList.value.split("\n")) {
    if (!line.trim()) continue;
    const [code, ...title] = line.trim().split(/\s+/);
    const key = code.toUpperCase().replace(/^К/, "K");
    if (!/^K[A-Z0-9]+$/.test(key) || rooms.has(key)) {
      roomStatus.textContent = "Проверьте код или повтор: " + code;
      return false;
    }
    rooms.set(key, title.length ? key + " · " + title.join(" ") : key);
  }
  const selected = room.value;
  room.options.length = 1;
  for (const [key, label] of rooms) room.add(new Option(label, key));
  room.value = rooms.has(selected) ? selected : "";
  for (const node of nodes) {
    const host = node.name.split(".")[0].toUpperCase();
    const [key, seat, extra] = host.split("-");
    node.role = host.endsWith("-T") ? "teacher"
      : rooms.has(key) && extra === undefined && /^\d+$/.test(seat) ? "student" : "staff";
    node.room = node.role !== "staff" && rooms.has(key) ? key : "";
    node.roomLabel = rooms.get(node.room);
  }
  return true;
}

element("saveRooms").addEventListener("click", () => {
  if (!applyRooms()) return;
  refresh();
  try {
    localStorage.setItem(roomKey, roomList.value);
    roomStatus.textContent = "Сохранено в этом браузере";
  } catch {
    roomStatus.textContent = "Применено до перезагрузки страницы. Хранилище браузера недоступно.";
  }
});
const cpuModels = new Map();

for (const node of nodes) {
  for (const model of node.cpu) cpuModels.set(model, (cpuModels.get(model) || 0) + 1);
  for (const item of node.printers) {
    if (["network", "discovery"].includes(item.connection)) {
      item.state = item.reachable === true ? "up" : item.reachable === false ? "down" : "unknown";
    } else if (item.connection === "usb") {
      item.state = "usb";
    }
    item.search = normalize([item.queue, item.model, item.backend, item.host, item.port,
      connectionNames[item.connection], item.mfp ? "МФУ MFP" : ""].join(" "));
  }
  node.date = dateFormat.format(new Date(node.updated));
  node.search = normalize([
    node.name, node.cpu.join(" "), node.threads, node.ram, node.date,
    node.workstation_user?.login, node.workstation_user?.gecos,
    node.disks.map(item => Object.values(item).join(" ")).join(" "),
    node.monitors.join(" "), node.gpu.join(" "), node.usb.join(" ")
  ].join(" "));
}

for (const [model, count] of [...cpuModels].sort((a,b) => collator.compare(a[0],b[0]))) {
  cpu.add(new Option(model + " (" + count + ")", model));
}
const modelKey = value => normalize(value).trim().replace(/\s+/g, " ");

function fillModelOptions(select, devicesFor) {
  const models = new Map();
  for (const node of nodes) {
    const seen = new Set();
    for (const {model} of devicesFor(node)) {
      const key = modelKey(model);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      if (!models.has(key)) models.set(key, {label: model.trim(), count: 0});
      models.get(key).count++;
    }
  }
  for (const [key, {label, count}] of [...models].sort((a, b) => collator.compare(a[1].label, b[1].label))) {
    select.add(new Option(label + " (" + count + ")", key));
  }
}

fillModelOptions(diskModel, node => node.disks);
fillModelOptions(printerModel, node => node.printers);
const screenModel = line => line.replace(/\s*\[[^\]]+\]$/, "").trim();
fillModelOptions(monitorModel, node => node.monitors.map(line => ({model: screenModel(line)})));
if (skipped) element("skipped").textContent = "Файлов не прочитано: " + skipped;

function put(parent, tag, value, className) {
  const child = document.createElement(tag);
  if (value) child.textContent = value;
  if (className) child.className = className;
  parent.append(child);
  return child;
}

function ramChange(alert) {
  const number = new Intl.NumberFormat("ru", {maximumFractionDigits: 2});
  const gib = bytes => number.format(bytes / 1024 ** 3);
  let label = gib(alert.before) + " → " + gib(alert.lowest) + " ГиБ";
  if (gib(alert.before) === gib(alert.lowest)) {
    label += " (−" + new Intl.NumberFormat("ru").format(alert.before - alert.lowest) + " Б)";
  }
  return label;
}

function showAckStatus(message) {
  const status = element("ackStatus");
  status.textContent = message;
  status.hidden = !message;
}

async function acknowledge(alert, button) {
  button.disabled = true;
  showAckStatus("");
  try {
    const response = await fetch("/ram-alerts/" + alert.id + "/ack", {
      method: "POST", headers: {"X-Puppet-Inventory": "ack"}
    });
    if (response.status === 409) {
      showAckStatus("Предупреждение уже изменилось. Обнови страницу, чтобы увидеть текущее состояние.");
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    pendingRam.delete(alert.node);
    renderRamAlerts();
    refresh();
  } catch (error) {
    showAckStatus("Не удалось подтвердить предупреждение: " + error.message);
    button.disabled = false;
  }
}

function renderRamAlerts() {
  const list = element("ramAlertList");
  list.replaceChildren();
  element("ramAlerts").hidden = !pendingRam.size;
  const readOnly = element("ramReadOnly");
  readOnly.hidden = acknowledgement === "enabled";
  readOnly.textContent = acknowledgement === "offline"
    ? "Снимок HTML. Подтверждение доступно на сервере."
    : "Для подтверждения открой страницу с разрешённого IP или через SSH-туннель.";
  for (const alert of pendingRam.values()) {
    const row = put(list, "li");
    put(row, "strong", alert.node);
    put(row, "span", ramChange(alert), "ram-alert");
    let note = "Зафиксировано " + dateFormat.format(new Date(alert.detected));
    if (alert.current !== alert.lowest) {
      note += " · последнее значение: " + (alert.current / 1024 ** 3).toLocaleString("ru", {maximumFractionDigits: 2}) + " ГиБ";
    }
    put(row, "span", note, "muted");
    if (acknowledgement === "enabled") {
      const button = put(row, "button", "Видел", "ack");
      button.type = "button";
      button.setAttribute("aria-label", "Видел уменьшение ОЗУ на " + alert.node);
      button.addEventListener("click", () => acknowledge(alert, button));
    }
  }
}

function renderNode(body, node) {
  const row = put(body, "tr");
  const host = put(row, "td", node.name);
  put(host, "div", [roles[node.role], node.roomLabel].filter(Boolean).join(" · "),
      node.role === "teacher" ? "workstation-user teacher" : "workstation-user muted");
  const user = node.workstation_user;
  if (user?.login) {
    const line = put(host, "div", [user.login, user.gecos].filter(Boolean).join(" · "), "workstation-user");
    const labels = {graphical:"Графическая сессия", graphical_remote:"Удалённая графическая сессия",
      home_mtime:"Последнее изменение /home"};
    const modified = user.home_mtime ? Date.parse(user.home_mtime) : NaN;
    const detail = Number.isFinite(modified) ? " · " + dateFormat.format(modified) : "";
    put(line, "div", labels[user.source] + detail, "muted");
  }
  const cpuCell = put(row, "td", node.cpu.join(" / ") || "—");
  if (node.threads) put(cpuCell, "div", "Логических CPU: " + node.threads, "muted");
  const ram = put(row, "td", node.ram || "—");
  const alert = pendingRam.get(node.name);
  if (alert) put(ram, "div", ramChange(alert), "ram-alert");

  const disks = put(row, "td");
  for (const item of node.disks) {
    const line = put(disks, "div", "", "item");
    put(line, "span", item.type || "Тип неизвестен", "tag");
    put(line, "span", [item.model, item.size].filter(Boolean).join(" · ") || item.name);
    if (item.model || item.size) put(line, "div", item.name, "muted");
  }
  if (!node.disks.length) put(disks, "span", "—", "muted");
  if (node.virtual && node.disks.length) put(disks, "div", "Диски гостевой ОС", "muted");

  const printers = put(row, "td");
  for (const item of node.printers) {
    const line = put(printers, "div", "", "item");
    if (item.state) {
      const [icon, hint] = printerStates[item.state];
      const marker = put(line, "span", icon + " ");
      marker.title = hint + " (последний сбор фактов агентом)";
      marker.setAttribute("aria-label", marker.title);
    }
    if (item.mfp) put(line, "span", "МФУ", "tag");
    const label = put(line, "span", item.model || item.queue);
    if (item.model_source === "ppd") label.title = "Модель указана в PPD очереди";
    const source = item.queue && item.model !== item.queue ? item.queue : "";
    const mode = connectionNames[item.connection] || connectionNames.unknown;
    const backend = item.connection === "unknown" ? item.backend : "";
    const status = item.state === "unknown" ? "Доступность неизвестна" : "";
    put(line, "div", [mode, item.host, status, backend, source]
      .filter(Boolean).join(" · "), "muted");
  }
  if (!node.printers.length || node.printer_status !== "ok") {
    const status = {missing:"Факт о принтерах отсутствует", unavailable:"CUPS недоступен",
      missing_lpstat:"Команда lpstat отсутствует", ok:"Очередей CUPS и USB-принтеров нет"};
    put(printers, "div", status[node.printer_status] || "Данные о CUPS отсутствуют", "muted");
  }

  const screens = put(row, "td");
  for (const line of node.monitors) put(screens, "div", line);
  if (!node.monitors.length) put(screens, "span", "—", "muted");
  const peripherals = put(row, "td");
  if (node.gpu.length || node.usb.length) {
    const details = put(peripherals, "details");
    put(details, "summary", "Показать");
    for (const [title, items] of [["GPU", node.gpu], ["USB", node.usb]]) {
      if (!items.length) continue;
      put(details, "p", title);
      const list = put(details, "ul");
      for (const item of items) put(list, "li", item);
    }
  } else {
    put(peripherals, "span", "—", "muted");
  }
  put(row, "td", node.date);
}

let sortKey = "name";
let sortDirection = 1;
const sortValue = {
  name: node => node.name, cpu: node => node.cpu.join(" "),
  ram: node => node.ram, updated: node => node.updated
};

function refresh() {
  const words = normalize(query.value).trim().split(/\s+/).filter(Boolean);
  let monitors = 0, disks = 0, printers = 0, gpu = 0, usb = 0;
  const visible = nodes.filter(node => {
    if (room.value && node.room !== room.value) return false;
    if (category.value === "academic" ? node.role === "staff" :
        category.value && category.value !== node.role) return false;
    const printerWords = words.filter(word => !node.search.includes(word));
    if (cpu.value && !node.cpu.includes(cpu.value)) return false;
    if (printer.value === "none" && (node.printer_status !== "ok" || node.printers.length)) return false;
    if (printer.value === "missing" && node.printer_status === "ok") return false;
    const screens = node.monitors.filter(line =>
      !monitorModel.value || modelKey(screenModel(line)) === monitorModel.value).length;
    if (monitorModel.value && !screens) return false;
    const drives = node.disks.filter(item =>
      (!disk.value || (item.type || "unknown") === disk.value) &&
      (!diskModel.value || modelKey(item.model) === diskModel.value)).length;
    if ((disk.value || diskModel.value) && !drives) return false;
    const devices = node.printers.filter(item =>
      printerWords.every(word => item.search.includes(word)) &&
      (!availability.value || item.state === availability.value) &&
      (!connection.value || item.connection === connection.value) &&
      (!printerModel.value || modelKey(item.model) === printerModel.value) &&
      (printer.value !== "mfp" || item.mfp)).length;
    if (!devices && (printerWords.length || availability.value || connection.value || printerModel.value ||
        printer.value === "any" || printer.value === "mfp")) return false;

    monitors += screens;
    disks += drives;
    printers += devices;
    gpu += node.gpu.length;
    usb += node.usb.length;
    return true;
  });
  visible.sort((a,b) => {
    if (sortKey === "ram" && a.ram_bytes !== b.ram_bytes) {
      if (a.ram_bytes === null) return 1;
      if (b.ram_bytes === null) return -1;
      return sortDirection * (a.ram_bytes - b.ram_bytes);
    }
    return sortDirection * collator.compare(sortValue[sortKey](a), sortValue[sortKey](b))
      || collator.compare(a.name,b.name);
  });
  const fragment = document.createDocumentFragment();
  for (const node of visible) renderNode(fragment, node);
  element("rows").replaceChildren(fragment);
  element("count").textContent = "Показано узлов: " + visible.length + " из " + nodes.length;
  element("monitorCount").textContent = "Мониторов: " + monitors;
  element("diskCount").textContent = "Дисков: " + disks;
  element("printerCount").textContent = "Записей о принтерах и МФУ: " + printers;
  element("gpuCount").textContent = "GPU: " + gpu;
  element("usbCount").textContent = "USB: " + usb;
  element("empty").hidden = Boolean(visible.length);
  element("empty").textContent = nodes.length ? "По выбранным условиям узлы не найдены." : "В кэше нет доступных файлов фактов.";
}

query.addEventListener("input", refresh);
for (const control of controls.slice(1)) control.addEventListener("change", refresh);
element("reset").addEventListener("click", () => {
  for (const control of controls) control.value = "";
  refresh();
  query.focus();
});
const sortButtons = [...document.querySelectorAll("[data-sort]")];
for (const button of sortButtons) button.addEventListener("click", () => {
  sortDirection = sortKey === button.dataset.sort ? -sortDirection : 1;
  sortKey = button.dataset.sort;
  for (const other of sortButtons) other.parentElement.removeAttribute("aria-sort");
  button.parentElement.setAttribute("aria-sort", sortDirection === 1 ? "ascending" : "descending");
  refresh();
});
roomList.value = "K33 Кабинет 3\nK44 Кабинет 4";
try {
  roomList.value = localStorage.getItem(roomKey) ?? roomList.value;
} catch {
  roomStatus.textContent = "Хранилище браузера недоступно.";
}
applyRooms();
renderRamAlerts();
refresh();
</script>
</body>
</html>
"""


def render(inventory, states, acknowledgement, show_users=False):
    alerts = [
        {"node": name, "current": state["ram_bytes"], **state["alert"]}
        for name, state in sorted(states.items())
        if state["alert"]
    ]
    nodes = []
    for raw_node in inventory["nodes"]:
        node = raw_node.copy()
        user = node.pop("workstation_user", {})
        if show_users and clean(user.get("login")) and user.get("source") in (
                "graphical", "graphical_remote", "home_mtime"):
            node["workstation_user"] = {field: clean(user.get(field))
                                        for field in ("login", "gecos", "source", "home_mtime")}
        nodes.append(node)
    data = {**inventory, "nodes": nodes, "ramAlerts": alerts, "acknowledgement": acknowledgement}
    payload = json.dumps(data, ensure_ascii=False)
    return PAGE.replace("__INVENTORY__", payload.replace("<", "\\u003c")).encode("utf-8")


def make_handler(directory, history, ack_from):
    class InventoryHandler(BaseHTTPRequestHandler):
        def can_acknowledge(self):
            return self.client_address[0] in {self.server.server_address[0], ack_from}

        def respond(self, include_body):
            if urlsplit(self.path).path != "/":
                self.send_error(404)
                return
            try:
                inventory = read_inventory(directory)
                states = history.observe(inventory["nodes"]) if history else {}
                mode = "enabled" if history and self.can_acknowledge() else "readonly"
                page = render(inventory, states, mode, show_users=True)
            except (OSError, ValueError) as error:
                self.log_error("Не удалось прочитать факты или состояние ОЗУ: %s", error)
                self.send_error(500, "Inventory data is unavailable")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            if include_body:
                self.wfile.write(page)

        def do_GET(self):
            self.respond(True)

        def do_HEAD(self):
            self.respond(False)

        def do_POST(self):
            match = re.fullmatch(r"/ram-alerts/([0-9a-f]{32})/ack", urlsplit(self.path).path)
            if not history or not match:
                self.send_error(404)
                return
            host_header = self.headers.get("Host", "")
            allowed_hosts = {"localhost", "127.0.0.1", self.server.server_address[0]}
            if (not self.can_acknowledge() or self.headers.get("X-Puppet-Inventory") != "ack"
                    or host_header.split(":", 1)[0].lower() not in allowed_hosts
                    or self.headers.get("Origin") != "http://" + host_header):
                self.send_error(403)
                return
            try:
                cleared = history.acknowledge(match.group(1))
            except (OSError, ValueError) as error:
                self.log_error("Не удалось обновить состояние ОЗУ: %s", error)
                self.send_error(500, "Inventory state is unavailable")
                return
            self.send_response(204 if cleared else 409)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return InventoryHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--facts-dir", type=Path, default=DEFAULT_FACTS,
                        help=f"каталог JSON-фактов (по умолчанию {DEFAULT_FACTS})")
    parser.add_argument("--port", type=int, default=8765, help="HTTP-порт (по умолчанию 8765)")
    state_options = parser.add_mutually_exclusive_group()
    state_options.add_argument("--state-file", type=Path, default=None,
                               help="включить отслеживание ОЗУ с указанным файлом")
    state_options.add_argument("--no-ram-state", action="store_true",
                               help="запустить просмотрщик без сохранения изменений ОЗУ")
    parser.add_argument("--ack-from", type=IPv4Address,
                        help="дополнительный IPv4-адрес, с которого доступна кнопка «Видел»")
    parser.add_argument("--html", type=Path, help="сохранить автономный HTML и завершиться")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port должен быть между 1 и 65535")
    history = None if not args.state_file else RamState(args.state_file.resolve())
    try:
        inventory = read_inventory(args.facts_dir)
        if args.html is not None:
            if args.html.suffix.lower() not in {".html", ".htm"}:
                parser.error("файл для --html должен иметь расширение .html или .htm")
            if history and args.html.resolve() == history.path:
                parser.error("укажи разные пути для --html и --state-file")
            args.html.write_bytes(render(inventory, history.read() if history else {}, "offline"))
            print(args.html.resolve())
            return
        ack_from = str(args.ack_from) if args.ack_from else None
        handler = make_handler(args.facts_dir, history, ack_from)
        with ThreadingHTTPServer((BIND_ADDRESS, args.port), handler) as server:
            stop = Event()
            watcher = None
            if history:
                history.observe(inventory["nodes"])
                watcher = Thread(target=watch_ram, args=(args.facts_dir, history, stop),
                                 name="puppet-ram-monitor")
                watcher.start()
            print(f"http://{BIND_ADDRESS}:{args.port}/ — {args.facts_dir}", flush=True)
            try:
                server.serve_forever()
            finally:
                stop.set()
                if watcher:
                    watcher.join()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
