#!/usr/bin/env python3
"""HyprCircuit — native Linux client (GTK4 + WebKitGTK)."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import GLib, Gtk, WebKit  # noqa: E402

APP_VERSION = "3.1.0"
APP_BASE = "https://meminxos.ru/s/b99b69f8c4467ce9/app"
UPDATE_MANIFEST = "https://meminxos.ru/s/b99b69f8c4467ce9/app-linux/latest.json"
HTTP_PORT = 20809
SOCKS_PORT = 20808
API_PORT = 20811
YGG_SOCKS_PORT = 20810
TUN_ADDRESS = "172.19.10.1/30"

HERE = Path(__file__).resolve().parent
BASE = HERE if (HERE / "bin-linux").exists() else HERE.parent
RENDERER = BASE / "renderer"
if not RENDERER.exists():
    RENDERER = HERE / "renderer"
BIN = BASE / "bin-linux" / "x64"
XRAY = BIN / "xray"
LIBXRAY = BIN / "libXray.so"
YGG = BIN / "yggstack"
YGG_CONFIG = BIN / "yggstack.json"

DATA = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "HyprCircuit"
STATE_FILE = DATA / "state.json"
XRAY_CONFIG = DATA / "xray.json"
XRAY_LOG = DATA / "xray.log"
YGG_LOG = DATA / "yggstack.log"

CHAIN_PROTOCOLS = {"vless", "vmess", "trojan", "ss", "socks"}
BLOCKED_RE = re.compile(
    r"Frankfurt|Франкфурт|Germany|Германия|(?:^|[^A-Za-z])DE(?:[^A-Za-z]|$)",
    re.IGNORECASE,
)


def now_ms() -> int:
    return int(time.time() * 1000)


def default_state() -> dict:
    return {
        "url": None,
        "keyHash": None,
        "keyScheme": None,
        "nodes": [],
        "selected": 0,
        "route": [],
        "mode": "proxy",
        "bypassDomains": [],
        "bypassIps": [],
        "proxyBackup": None,
        "wasConnected": False,
        "attempts": {"failures": 0, "lockedUntil": 0},
    }


def load_state() -> dict:
    DATA.mkdir(parents=True, exist_ok=True)
    state = default_state()
    try:
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                state.update(data)
    except Exception:
        pass
    state["mode"] = "tun" if state.get("mode") == "tun" else "proxy"
    state["nodes"] = list(state.get("nodes") or [])
    state["route"] = list(state.get("route") or [])
    state["bypassDomains"] = list(state.get("bypassDomains") or [])
    state["bypassIps"] = list(state.get("bypassIps") or [])
    if not isinstance(state.get("attempts"), dict):
        state["attempts"] = {"failures": 0, "lockedUntil": 0}
    return state


def save_state(state: dict) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    tmp.replace(STATE_FILE)


def is_blocked(node: dict | None) -> bool:
    if not node:
        return True
    return bool(BLOCKED_RE.search(node.get("name") or "")) or node.get("host") == "188.40.132.242"


def link_base(link: str) -> str:
    return (link or "").split("#", 1)[0]


def is_chainable(node: dict | None) -> bool:
    return bool(
        node
        and not node.get("ygg")
        and (node.get("protocol") or "") in CHAIN_PROTOCOLS
        and not is_blocked(node)
    )


class LinkConverter:
    def __init__(self) -> None:
        self._lib = None
        self._error = None

    def _load(self):
        if self._lib is not None or self._error is not None:
            return
        try:
            lib = ctypes.CDLL(str(LIBXRAY))
            lib.CGoInvoke.restype = ctypes.c_void_p
            lib.CGoInvoke.argtypes = [ctypes.c_char_p]
            lib.CGoFree.restype = None
            lib.CGoFree.argtypes = [ctypes.c_void_p]
            self._lib = lib
        except Exception as exc:
            self._error = str(exc)

    def convert(self, link: str) -> list:
        self._load()
        if self._lib is None:
            raise RuntimeError(self._error or "libXray не загрузился")
        request = json.dumps(
            {
                "apiVersion": 3,
                "method": "convertShareLinksToXrayJson",
                "payload": {"text": link},
            }
        ).encode("utf-8")
        ptr = self._lib.CGoInvoke(request)
        if not ptr:
            raise RuntimeError("libXray вернул пустой ответ")
        try:
            raw = ctypes.string_at(ptr).decode("utf-8", "replace")
        finally:
            self._lib.CGoFree(ptr)
        response = json.loads(raw)
        if not response.get("success"):
            raise RuntimeError(response.get("error") or "конвертация не удалась")
        return response["data"]["outbounds"]


CONVERTER = LinkConverter()


def parse_query(query: str) -> dict:
    result = {}
    for part in (query or "").lstrip("?").split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        result[urllib.parse.unquote(key)] = urllib.parse.unquote(value.replace("+", " "))
    return result


def decode_subscription(body: str) -> str:
    compact = re.sub(r"\s+", "", body or "")
    if compact and "://" not in compact:
        try:
            decoded = urllib.parse.unquote(compact)
            import base64

            decoded = base64.b64decode(decoded + "=" * (-len(decoded) % 4)).decode("utf-8")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return body or ""


def parse_nodes(body: str) -> list[dict]:
    text = decode_subscription(body)
    nodes = []
    for line in re.split(r"\r?\n", text):
        raw = line.strip()
        if "://" not in raw:
            continue
        try:
            url = urllib.parse.urlsplit(raw)
        except Exception:
            continue
        scheme = (url.scheme or "").lower()
        if scheme not in {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2"}:
            continue
        is_quic = scheme in {"hysteria2", "hy2"}
        query = parse_query(url.query)
        host = (url.hostname or "").strip("[]")
        try:
            port = url.port or 443
        except ValueError:
            port = 443
        name = urllib.parse.unquote(url.fragment) if url.fragment else f"{host}:{port}"
        transport = (query.get("type") or ("quic" if is_quic else "tcp")).lower()
        security = (
            query.get("security")
            or ("tls" if is_quic or query.get("tls") == "tls" else "none")
        ).lower()
        ygg = bool(re.match(r"^0*20[0-3]:", host, re.IGNORECASE))
        nodes.append(
            {
                "name": name,
                "link": raw,
                "protocol": "hysteria2" if scheme == "hy2" else scheme,
                "host": host,
                "port": port,
                "transport": transport,
                "security": security,
                "ygg": ygg,
                "group": "bot",
                "legacy": False,
                "note": "",
                "outbounds": None,
                "error": None,
                "ping": None,
                "pingStatus": None,
            }
        )
    return [n for n in nodes if not is_blocked(n)]


def prepare_outbounds(node: dict) -> list:
    outbounds = node.get("outbounds")
    if outbounds is None:
        outbounds = CONVERTER.convert(node["link"])
    outbounds = json.loads(json.dumps(outbounds))
    if not node.get("ygg"):
        return outbounds
    for outbound in outbounds:
        settings = outbound.get("settings") or {}
        if settings.get("address"):
            settings["address"] = str(settings["address"]).strip("[]")
        stream = outbound.setdefault("streamSettings", {})
        sockopt = stream.setdefault("sockopt", {})
        sockopt["dialerProxy"] = "ygg-socks"
    outbounds.append(
        {
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": YGG_SOCKS_PORT}]},
            "tag": "ygg-socks",
        }
    )
    return outbounds


def route_nodes(state: dict) -> list[dict]:
    links = state.get("route") or []
    by_link = {n["link"]: n for n in state.get("nodes") or []}
    nodes = [by_link[link] for link in links if link in by_link]
    if nodes:
        return nodes
    selected = state.get("selected") or 0
    nodes_all = state.get("nodes") or []
    if 0 <= selected < len(nodes_all):
        return [nodes_all[selected]]
    return []


def validate_route(nodes: list[dict]) -> list[dict]:
    if not nodes:
        raise RuntimeError("Маршрут пуст")
    if any(is_blocked(n) for n in nodes):
        raise RuntimeError("Этот узел удалён из приложения")
    if len(nodes) == 1:
        if nodes[0].get("protocol") == "ygg":
            raise RuntimeError("Ygg-пир — это транспорт, а не точка выхода")
        return nodes
    for index, node in enumerate(nodes):
        if node.get("ygg"):
            if index != 0:
                raise RuntimeError(
                    "Yggdrasil может быть только первым — транспортным узлом перед выходом"
                )
            continue
        if not is_chainable(node):
            raise RuntimeError(
                f"Узел «{node.get('name')}» нельзя использовать в цепочке: "
                "нужен VLESS/VMess/Trojan/SS/SOCKS"
            )
    return nodes


def build_outbounds_route(nodes: list[dict]) -> tuple[list, str | None]:
    if len(nodes) == 1:
        outbounds = prepare_outbounds(nodes[0])
        main = outbounds[0] if outbounds else None
        if main is not None:
            if not main.get("tag") or main.get("tag") == "ygg-socks":
                main["tag"] = "exit"
        return outbounds, (main.get("tag") if main else None)
    hops = []
    extras = []
    for index, node in enumerate(nodes):
        prepared = json.loads(json.dumps(prepare_outbounds(node)))
        main = prepared[0]
        main["tag"] = f"hop-{index}"
        stream = main.setdefault("streamSettings", {})
        if index > 0:
            stream.setdefault("sockopt", {})["dialerProxy"] = f"hop-{index - 1}"
        elif node.get("ygg"):
            stream.setdefault("sockopt", {})["dialerProxy"] = "ygg-socks"
            for extra in prepared[1:]:
                tag = extra.get("tag")
                if tag and not any(e.get("tag") == tag for e in extras):
                    extras.append(extra)
        else:
            sockopt = stream.get("sockopt")
            if isinstance(sockopt, dict):
                sockopt.pop("dialerProxy", None)
        hops.append(main)
    ordered = list(reversed(hops)) + extras
    return ordered, hops[-1].get("tag")


def build_tun_inbound() -> dict:
    return {
        "tag": "tun-in",
        "protocol": "tun",
        "settings": {
            "name": "HyprCircuit",
            "desc": "TUN",
            "mtu": 1400,
            "gateway": [TUN_ADDRESS],
            "dns": ["1.1.1.1", "8.8.8.8"],
            "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]},
    }


def build_config(state: dict, nodes: list[dict]) -> dict:
    outbounds, _ = build_outbounds_route(nodes)
    inbounds = [
        {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": HTTP_PORT},
        {
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": SOCKS_PORT,
            "settings": {"udp": True},
        },
        {
            "tag": "api",
            "protocol": "dokodemo-door",
            "listen": "127.0.0.1",
            "port": API_PORT,
            "settings": {"address": "127.0.0.1"},
        },
    ]
    rules = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
    if state.get("mode") == "tun":
        inbounds.append(build_tun_inbound())
        rules.append({"type": "field", "inboundTag": ["tun-in"], "port": 53, "outboundTag": "dns-out"})
    bypass_domains = []
    for item in state.get("bypassDomains") or []:
        item = (item or "").strip()
        if not item:
            continue
        if re.match(r"^(domain|full|regexp|keyword):", item, re.IGNORECASE):
            bypass_domains.append(item)
        else:
            value = re.sub(r"^https?://", "", item, flags=re.IGNORECASE)
            value = re.sub(r"/.*$", "", value)
            value = re.sub(r"^\*\.", "", value)
            bypass_domains.append("domain:" + value)
    if bypass_domains:
        rules.append({"type": "field", "domain": sorted(set(bypass_domains)), "outboundTag": "bypass-direct"})
    bypass_ips = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
    for item in state.get("bypassIps") or []:
        item = (item or "").strip()
        if item:
            bypass_ips.append(item)
    rules.append({"type": "field", "ip": list(dict.fromkeys(bypass_ips)), "outboundTag": "bypass-direct"})
    outbounds.append({"tag": "bypass-direct", "protocol": "freedom", "settings": {}})
    if state.get("mode") == "tun":
        outbounds.append({"tag": "dns-out", "protocol": "dns"})
    config = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            }
        },
        "inbounds": inbounds,
        "routing": {"rules": rules},
        "outbounds": outbounds,
    }
    if state.get("mode") == "tun":
        config["fakedns"] = {"ipPool": "198.18.0.0/15", "poolSize": 65535}
        config["dns"] = {"servers": ["fakedns"]}
    return config


class Core:
    def __init__(self, window=None):
        self.window = window
        self.lock = threading.RLock()
        self.state = load_state()
        self.xray = None
        self.ygg = None
        self.traffic = {"down": 0, "up": 0, "downRate": 0, "upRate": 0, "prevDown": 0, "prevUp": 0, "at": now_ms()}
        self.traffic_stop = threading.Event()
        self.xray_version = ""
        self.last_auto_sync = 0
        self._read_version()
        if self.state.get("wasConnected") or self.state.get("proxyBackup"):
            try:
                self.restore_proxy()
            except Exception:
                pass
            self._kill_by_name("xray")
            self._kill_by_name("yggstack")
            self.state["wasConnected"] = False
            self.save()

    def save(self):
        with self.lock:
            save_state(self.state)

    def _read_version(self):
        try:
            out = subprocess.run([str(XRAY), "version"], cwd=str(BIN), capture_output=True, text=True, timeout=5).stdout
            match = re.search(r"Xray\s+([\d.]+)", out, re.IGNORECASE)
            self.xray_version = match.group(1) if match else (out.splitlines()[0].strip() if out else "")
        except Exception:
            self.xray_version = ""

    def public_state(self) -> dict:
        with self.lock:
            nodes = [
                {
                    "name": n.get("name"),
                    "protocol": n.get("protocol"),
                    "host": n.get("host"),
                    "port": n.get("port"),
                    "transport": n.get("transport"),
                    "security": n.get("security"),
                    "ygg": bool(n.get("ygg")),
                    "group": n.get("group") or "bot",
                    "legacy": bool(n.get("legacy")),
                    "note": n.get("note") or None,
                    "link": n.get("link"),
                    "ping": n.get("ping"),
                    "pingStatus": n.get("pingStatus"),
                    "error": n.get("error"),
                }
                for n in self.state.get("nodes") or []
            ]
            return {
                "registered": bool(self.state.get("url")),
                "url": self.state.get("url"),
                "keyHash": self.state.get("keyHash"),
                "keyScheme": self.state.get("keyScheme"),
                "selected": self.state.get("selected") or 0,
                "connected": bool(self.xray and self.xray.poll() is None),
                "yggRunning": bool(self.ygg and self.ygg.poll() is None),
                "version": self.xray_version,
                "appVersion": APP_VERSION,
                "mode": self.state.get("mode") or "proxy",
                "platform": "linux",
                "admin": is_admin(),
                "route": list(self.state.get("route") or []),
                "bypassDomains": list(self.state.get("bypassDomains") or []),
                "bypassIps": list(self.state.get("bypassIps") or []),
                "traffic": {
                    "down": round(self.traffic["down"]),
                    "up": round(self.traffic["up"]),
                    "downRate": round(self.traffic["downRate"]),
                    "upRate": round(self.traffic["upRate"]),
                },
                "nodes": nodes,
            }

    def fetch_text(self, url: str, allow404: bool = False) -> str | None:
        req = urllib.request.Request(url, headers={"User-Agent": f"HyprCircuit-Linux/{APP_VERSION}", "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                return response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and allow404:
                return None
            raise RuntimeError(f"HTTP {exc.code}")
        except Exception as exc:
            raise RuntimeError(str(exc))

    def register(self, raw_key: str) -> dict:
        value = (raw_key or "").strip()
        if value.lower().startswith("hyprcircuit://key="):
            value = urllib.parse.unquote(value[len("hyprcircuit://key="):])
        value = re.sub(r"[\s\u200B-\u200D\uFEFF]", "", value)
        if len(value) < 40:
            raise RuntimeError("Ключ слишком короткий — нужен ключ из бота (~86 символов)")
        candidates = [
            ("v2", hashlib.sha256(f"HyprCircuit:v2:{value}".encode()).hexdigest()),
            ("v1", hashlib.sha256(value.encode()).hexdigest()),
        ]
        found = None
        for scheme, digest in candidates:
            url = f"{APP_BASE}/{digest}.txt"
            body = self.fetch_text(url, True)
            if body and body.strip():
                found = (scheme, digest, url)
                break
        if not found:
            self.state["attempts"]["failures"] = int(self.state["attempts"].get("failures", 0)) + 1
            self.save()
            time.sleep(0.7)
            raise RuntimeError("Ключ не принят. Проверь ключ или создай новый в боте.")
        self.state["attempts"] = {"failures": 0, "lockedUntil": 0}
        self.state["keyScheme"], self.state["keyHash"], self.state["url"] = found
        self.sync()
        self.save()
        return self.public_state()

    def sync(self) -> dict:
        if not self.state.get("url"):
            raise RuntimeError("Сначала активируй ключ")
        nodes = parse_nodes(self.fetch_text(self.state["url"]) or "")
        if not nodes:
            raise RuntimeError("В подписке нет конфигов")
        for node in nodes:
            try:
                node["outbounds"] = CONVERTER.convert(node["link"])
            except Exception as exc:
                node["error"] = str(exc)
        previous = None
        selected = self.state.get("selected") or 0
        if 0 <= selected < len(self.state.get("nodes") or []):
            previous = self.state["nodes"][selected]
        self.state["nodes"] = [n for n in nodes if not is_blocked(n)]
        previous_index = -1
        if previous:
            for i, node in enumerate(self.state["nodes"]):
                if node.get("link") == previous.get("link"):
                    previous_index = i
                    break
        self.state["selected"] = previous_index if previous_index >= 0 else 0
        links = {n.get("link") for n in self.state["nodes"]}
        self.state["route"] = [link for link in (self.state.get("route") or []) if link in links]
        self.save()
        threading.Thread(target=self.ping_nodes, daemon=True).start()
        return self.public_state()

    def select(self, index: int) -> dict:
        index = int(index)
        if 0 <= index < len(self.state.get("nodes") or []):
            self.state["selected"] = index
            self.state["route"] = []
            self.save()
        return self.public_state()

    def set_route(self, links) -> dict:
        if self.xray and self.xray.poll() is None:
            raise RuntimeError("Сначала отключись от сети")
        unique = list(dict.fromkeys([str(x) for x in (links or [])]))
        by_link = {n["link"]: n for n in self.state.get("nodes") or []}
        nodes = [by_link[link] for link in unique if link in by_link]
        if nodes:
            validate_route(nodes)
        self.state["route"] = [n["link"] for n in nodes]
        self.save()
        return self.public_state()

    def set_mode(self, mode: str) -> dict:
        if self.xray and self.xray.poll() is None:
            raise RuntimeError("Сначала отключись от сети")
        self.state["mode"] = "tun" if mode == "tun" else "proxy"
        self.save()
        return self.public_state()

    def set_bypass(self, domains, ips) -> dict:
        if self.xray and self.xray.poll() is None:
            raise RuntimeError("Сначала отключись от сети")
        self.state["bypassDomains"] = list(dict.fromkeys([str(x).strip() for x in (domains or []) if str(x).strip()]))
        self.state["bypassIps"] = list(dict.fromkeys([str(x).strip() for x in (ips or []) if str(x).strip()]))
        self.save()
        return self.public_state()

    def ping_nodes(self) -> dict:
        nodes = list(self.state.get("nodes") or [])
        index = -1
        index_lock = threading.Lock()

        def worker():
            nonlocal index
            while True:
                with index_lock:
                    index += 1
                    current = index
                if current >= len(nodes):
                    return
                node = nodes[current]
                if node.get("protocol") == "ygg" or node.get("ygg"):
                    node["ping"] = None
                    node["pingStatus"] = "ygg"
                    continue
                host = node.get("host")
                port = 443 if node.get("protocol") == "hysteria2" else int(node.get("port") or 443)
                started = now_ms()
                try:
                    with socket.create_connection((host, port), timeout=2.5):
                        node["ping"] = now_ms() - started
                        node["pingStatus"] = "ok"
                except socket.timeout:
                    node["ping"] = None
                    node["pingStatus"] = "timeout"
                except Exception:
                    node["ping"] = None
                    node["pingStatus"] = "error"

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.save()
        return self.public_state()

    # ---- system proxy -------------------------------------------------
    def _gsettings(self, *args):
        try:
            return subprocess.run(["gsettings", *args], capture_output=True, text=True, timeout=5).stdout.strip()
        except Exception:
            return None

    def enable_proxy(self):
        if not shutil.which("gsettings"):
            return
        with self.lock:
            if not self.state.get("proxyBackup"):
                self.state["proxyBackup"] = {
                    "kind": "gsettings",
                    "mode": self._gsettings("get", "org.gnome.system.proxy", "mode"),
                    "httpHost": self._gsettings("get", "org.gnome.system.proxy.http", "host"),
                    "httpPort": self._gsettings("get", "org.gnome.system.proxy.http", "port"),
                    "httpsHost": self._gsettings("get", "org.gnome.system.proxy.https", "host"),
                    "httpsPort": self._gsettings("get", "org.gnome.system.proxy.https", "port"),
                    "socksHost": self._gsettings("get", "org.gnome.system.proxy.socks", "host"),
                    "socksPort": self._gsettings("get", "org.gnome.system.proxy.socks", "port"),
                    "ignore": self._gsettings("get", "org.gnome.system.proxy", "ignore-hosts"),
                }
                self.save()
        self._gsettings("set", "org.gnome.system.proxy", "mode", "'manual'")
        self._gsettings("set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'")
        self._gsettings("set", "org.gnome.system.proxy.http", "port", str(HTTP_PORT))
        self._gsettings("set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'")
        self._gsettings("set", "org.gnome.system.proxy.https", "port", str(HTTP_PORT))
        self._gsettings("set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'")
        self._gsettings("set", "org.gnome.system.proxy.socks", "port", str(SOCKS_PORT))
        self._gsettings("set", "org.gnome.system.proxy", "ignore-hosts", "['localhost','127.0.0.1','::1']")

    def restore_proxy(self):
        backup = self.state.get("proxyBackup")
        if not backup or backup.get("kind") != "gsettings":
            return
        for schema, key, field in [
            ("org.gnome.system.proxy", "mode", "mode"),
            ("org.gnome.system.proxy.http", "host", "httpHost"),
            ("org.gnome.system.proxy.http", "port", "httpPort"),
            ("org.gnome.system.proxy.https", "host", "httpsHost"),
            ("org.gnome.system.proxy.https", "port", "httpsPort"),
            ("org.gnome.system.proxy.socks", "host", "socksHost"),
            ("org.gnome.system.proxy.socks", "port", "socksPort"),
            ("org.gnome.system.proxy", "ignore-hosts", "ignore"),
        ]:
            value = backup.get(field)
            if value:
                self._gsettings("set", schema, key, value)
        self.state["proxyBackup"] = None
        self.save()

    # ---- xray / ygg ---------------------------------------------------
    def _start(self, argv, log_path: Path):
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = open(log_path, "w", encoding="utf-8")
        return subprocess.Popen(
            argv,
            cwd=str(BIN),
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )

    def _wait_port(self, port: int, timeout: float) -> None:
        started = time.time()
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    return
            except Exception:
                pass
            if time.time() - started > timeout:
                raise RuntimeError("Xray не открыл локальный порт")
            time.sleep(0.2)

    def _kill_by_name(self, name: str):
        subprocess.run(["pkill", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ensure_ygg(self):
        if self.ygg and self.ygg.poll() is None:
            return
        self.ygg = self._start([str(YGG), "-useconffile", str(YGG_CONFIG), "-socks", f"127.0.0.1:{YGG_SOCKS_PORT}"], YGG_LOG)
        self._wait_port(YGG_SOCKS_PORT, 12)
        time.sleep(10)

    def stop_ygg(self):
        if self.ygg:
            try:
                self.ygg.terminate()
            except Exception:
                pass
            self.ygg = None

    def connect(self) -> dict:
        if self.xray and self.xray.poll() is None:
            self.disconnect()
        nodes = validate_route(route_nodes(self.state))
        single = nodes[0] if len(nodes) == 1 else None
        if single and single.get("protocol") == "ygg":
            raise RuntimeError("Это Ygg-пир, а не конфиг. Выбери «memin-ygg-tcp» или «memin-ygg».")
        if self.state.get("mode") == "tun" and not is_admin():
            raise RuntimeError("TUN_MODE_NEEDS_ADMIN")
        if any(n.get("ygg") for n in nodes):
            self.ensure_ygg()
        self.restore_proxy()
        config = build_config(self.state, nodes)
        DATA.mkdir(parents=True, exist_ok=True)
        XRAY_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")
        self.xray = self._start([str(XRAY), "run", "-c", str(XRAY_CONFIG)], XRAY_LOG)
        self.state["wasConnected"] = True
        self.save()
        try:
            self._wait_port(HTTP_PORT, 8)
            if self.xray.poll() is not None:
                raise RuntimeError("Xray завершился сразу после запуска")
        except Exception as exc:
            self._stop_xray()
            raise RuntimeError(str(exc) + "\n" + self.log_tail())
        self._start_traffic()
        if self.state.get("mode") != "tun" and not os.environ.get("HYPR_NO_SYSTEM_PROXY"):
            self.enable_proxy()
        return self.public_state()

    def disconnect(self) -> dict:
        self.restore_proxy()
        self._stop_traffic()
        self._stop_xray()
        self.stop_ygg()
        self.state["wasConnected"] = False
        self.save()
        return self.public_state()

    def _stop_xray(self):
        if self.xray:
            try:
                self.xray.terminate()
                self.xray.wait(timeout=3)
            except Exception:
                try:
                    self.xray.kill()
                except Exception:
                    pass
            self.xray = None

    def logout(self) -> dict:
        self.disconnect()
        self.state = default_state()
        self.save()
        return self.public_state()

    # ---- traffic ------------------------------------------------------
    def _start_traffic(self):
        self._stop_traffic()
        self.traffic = {"down": 0, "up": 0, "downRate": 0, "upRate": 0, "prevDown": 0, "prevUp": 0, "at": now_ms()}
        self.traffic_stop = threading.Event()

        def loop():
            while not self.traffic_stop.wait(1.0):
                if not self.xray or self.xray.poll() is not None:
                    break
                sample = self._read_traffic()
                if not sample:
                    continue
                now = now_ms()
                dt = max(0.25, (now - self.traffic["at"]) / 1000.0)
                if sample[0] < self.traffic["prevDown"] or sample[1] < self.traffic["prevUp"]:
                    self.traffic["prevDown"] = 0
                    self.traffic["prevUp"] = 0
                self.traffic["downRate"] = max(0, sample[0] - self.traffic["prevDown"]) / dt
                self.traffic["upRate"] = max(0, sample[1] - self.traffic["prevUp"]) / dt
                self.traffic["down"], self.traffic["up"] = sample
                self.traffic["prevDown"], self.traffic["prevUp"] = sample
                self.traffic["at"] = now

        threading.Thread(target=loop, daemon=True).start()

    def _stop_traffic(self):
        try:
            self.traffic_stop.set()
        except Exception:
            pass

    def _read_traffic(self):
        try:
            out = subprocess.run(
                [str(XRAY), "api", "statsquery", f"--server=127.0.0.1:{API_PORT}"],
                cwd=str(BIN),
                capture_output=True,
                text=True,
                timeout=4,
            )
            if out.returncode != 0 or not out.stdout:
                return None
            data = json.loads(out.stdout)
            down = up = 0
            for item in data.get("stat") or []:
                name = item.get("name") or ""
                if not name.startswith(("inbound>>>http-in>>>", "inbound>>>socks-in>>>", "inbound>>>tun-in>>>")):
                    continue
                value = int(item.get("value") or 0)
                if name.endswith(">>>downlink"):
                    down += value
                elif name.endswith(">>>uplink"):
                    up += value
            return down, up
        except Exception:
            return None

    def log_tail(self) -> str:
        try:
            lines = XRAY_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(lines[-8:])
        except Exception:
            return ""

    def read_logs(self) -> list[dict]:
        result = []
        for source, path in (("xray", XRAY_LOG), ("ygg", YGG_LOG)):
            try:
                lines = [l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
                for line in lines[-250:]:
                    result.append({"source": source, "line": line})
            except Exception:
                pass
        return result[-400:]

    # ---- update / misc ------------------------------------------------
    def update(self) -> dict:
        try:
            data = json.loads(self.fetch_text(UPDATE_MANIFEST) or "{}")
            remote = str(data.get("version") or "0")
            if not is_newer(remote, APP_VERSION):
                return {"status": "latest", "version": APP_VERSION}
            url = data.get("url")
            if not url:
                raise RuntimeError("В манифесте нет ссылки на обновление")
            target = Path(tempfile.gettempdir()) / f"hyprcircuit-{remote}.deb"
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"HyprCircuit-Linux/{APP_VERSION}"}), timeout=60) as response:
                target.write_bytes(response.read())
            os.chmod(target, 0o755)
            subprocess.Popen(["xdg-open", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"status": "updating", "version": remote}
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def auto_sync(self):
        if not self.state.get("url"):
            return
        if now_ms() - self.last_auto_sync < 5 * 60 * 1000:
            return
        self.last_auto_sync = now_ms()
        threading.Thread(target=lambda: self._safe(self.sync), daemon=True).start()

    def _safe(self, func, *args):
        try:
            return func(*args)
        except Exception as exc:
            if self.window:
                self.window.emit_update({"phase": "error", "message": str(exc)})
            return None


def is_admin() -> bool:
    return os.geteuid() == 0


def is_newer(remote: str, local: str) -> bool:
    def parts(value):
        return [int(p) if p.isdigit() else 0 for p in re.sub(r"^v", "", str(value), flags=re.I).split(".")]

    a, b = parts(remote), parts(local)
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else 0
        right = b[i] if i < len(b) else 0
        if left != right:
            return left > right
    return False


class Window(Gtk.ApplicationWindow):
    def __init__(self, app, smoke=False, selftest_key=None, tun_connect=False):
        super().__init__(application=app)
        self.set_title("HyprCircuit")
        self.set_default_size(620, 860)
        self.set_icon_name("hyprcircuit")
        self.core = Core(self)
        self.smoke = smoke
        self.selftest_key = selftest_key
        self.webview = WebKit.WebView()
        self.webview.set_hexpand(True)
        self.webview.set_vexpand(True)
        settings = self.webview.get_settings()
        settings.set_enable_javascript(True)
        settings.set_enable_write_console_messages_to_stdout(True)
        try:
            settings.set_allow_file_access_from_file_urls(True)
            settings.set_allow_universal_access_from_file_urls(True)
        except Exception:
            pass
        manager = self.webview.get_user_content_manager()
        manager.register_script_message_handler("api", None)
        manager.connect("script-message-received::api", self._on_message)
        self.set_child(self.webview)
        self.webview.load_uri((RENDERER / "index.html").as_uri())
        self.connect("close-request", self._on_close)
        self.connect("notify::is-active", self._on_active)
        if smoke:
            GLib.timeout_add(6000, self._smoke_done)
        if selftest_key:
            GLib.timeout_add(500, lambda: self._selftest())
        if tun_connect and is_admin() and self.core.state.get("mode") == "tun":
            GLib.timeout_add(800, self._auto_connect)

    def _auto_connect(self):
        def run():
            try:
                self.core.connect()
            except Exception as exc:
                print("auto connect error", exc, flush=True)
        threading.Thread(target=run, daemon=True).start()
        return False

    def _smoke_done(self):
        try:
            self.webview.evaluate_javascript(
                "console.log('BODY:'+document.body.innerText.slice(0,600));",
                -1, None, None, None, None, None,
            )
        except Exception:
            pass
        GLib.timeout_add(800, self._smoke_quit)
        return False

    def _smoke_quit(self):
        print("SMOKE OK", flush=True)
        self.get_application().quit()
        return False

    def _selftest(self):
        def run():
            try:
                if self.selftest_key:
                    self.core.register(self.selftest_key)
                print("SELFTEST", json.dumps(self.core.public_state(), ensure_ascii=False)[:500], flush=True)
            except Exception as exc:
                print("SELFTEST ERROR", exc, flush=True)
        threading.Thread(target=run, daemon=True).start()
        return False

    def _on_active(self, *_):
        if self.is_active():
            self.core.auto_sync()

    def _on_close(self, *_):
        self.core.disconnect()
        self.get_application().quit()
        return False

    def _on_message(self, manager, result):
        try:
            value = result.get_js_value() if hasattr(result, "get_js_value") else result
            raw = value.to_json(0)
            message = json.loads(raw)
        except Exception as exc:
            print("bridge parse error", exc, flush=True)
            return
        threading.Thread(target=self._handle, args=(message,), daemon=True).start()

    def _handle(self, message):
        msg_id = message.get("id")
        method = message.get("method")
        args = message.get("args") or []
        try:
            value = self._dispatch(method, args)
            self.emit_resolve({"type": "resolve", "id": msg_id, "ok": True, "value": value})
        except Exception as exc:
            self.emit_resolve({"type": "resolve", "id": msg_id, "ok": False, "error": str(exc)})

    def _dispatch(self, method, args):
        core = self.core
        if method == "state":
            return core.public_state()
        if method == "register":
            return core.register(str(args[0] if args else ""))
        if method == "sync":
            return core.sync()
        if method == "select":
            return core.select(int(args[0] if args else 0))
        if method == "setRoute":
            return core.set_route(args[0] if args else [])
        if method == "setMode":
            return core.set_mode(str(args[0] if args else "proxy"))
        if method == "setBypass":
            return core.set_bypass(args[0] if len(args) > 0 else [], args[1] if len(args) > 1 else [])
        if method == "connect":
            return core.connect()
        if method == "disconnect":
            return core.disconnect()
        if method == "logout":
            return core.logout()
        if method == "ping":
            return core.ping_nodes()
        if method == "getLogs":
            return core.read_logs()
        if method == "update":
            return core.update()
        if method == "readClipboard":
            return read_clipboard()
        if method == "writeClipboard":
            write_clipboard(str(args[0] if args else ""))
            return True
        if method == "openExternal":
            url = str(args[0] if args else "")
            if url:
                subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if method == "openLog":
            subprocess.Popen(["xdg-open", str(XRAY_LOG if XRAY_LOG.exists() else DATA)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if method == "openLogFile":
            subprocess.Popen(["xdg-open", str(XRAY_LOG)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if method == "elevate":
            elevate()
            GLib.timeout_add(400, lambda: self.get_application().quit())
            return True
        raise RuntimeError("Неизвестный метод: " + str(method))

    def emit_resolve(self, payload):
        GLib.idle_add(self._eval, "window.__hyprResolve(" + json.dumps(payload, ensure_ascii=False) + ");")

    def emit_update(self, payload):
        GLib.idle_add(self._eval, "window.__hyprEvent(" + json.dumps({"type": "update-status", "data": payload}, ensure_ascii=False) + ");")

    def _eval(self, script):
        try:
            self.webview.evaluate_javascript(script, -1, None, None, None, None, None)
        except Exception as exc:
            print("eval error", exc, flush=True)
        return False


def read_clipboard() -> str:
    for cmd in (["wl-paste", "--no-newline"], ["xclip", "-selection", "clipboard", "-o"]):
        if shutil.which(cmd[0]):
            try:
                return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
            except Exception:
                pass
    return ""


def write_clipboard(text: str) -> None:
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, timeout=3)
                return
            except Exception:
                pass


def elevate() -> None:
    target = shutil.which("hyprcircuit")
    if target:
        argv = [target, "--tun-connect"]
    else:
        argv = [sys.executable, str(Path(__file__).resolve()), "--tun-connect"]
    if shutil.which("pkexec"):
        subprocess.Popen(["pkexec", *argv], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen(["xdg-open", "https://hypr.meminxos.ru/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class App(Gtk.Application):
    def __init__(self, smoke=False, selftest_key=None, tun_connect=False):
        super().__init__(application_id="ru.hyprcircuit.linux")
        self.smoke = smoke
        self.selftest_key = selftest_key
        self.tun_connect = tun_connect
        self.window = None

    def do_activate(self):
        if not self.window:
            self.window = Window(self, self.smoke, self.selftest_key, self.tun_connect)
        self.window.present()


def main():
    smoke = "--smoke" in sys.argv
    tun_connect = "--tun-connect" in sys.argv
    selftest_key = None
    for i, arg in enumerate(sys.argv):
        if arg == "--selftest-key" and i + 1 < len(sys.argv):
            selftest_key = sys.argv[i + 1]
    app = App(smoke, selftest_key, tun_connect)
    app.run([sys.argv[0]])


if __name__ == "__main__":
    main()
