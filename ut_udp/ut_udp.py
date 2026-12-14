# -*- coding: utf-8 -*-
"""
ut_udp.py — локальное управление TeraESP по ZProtocol (UDP 9071).

Примеры:
    py ut_udp.py ping                       найти платы в сети
    py ut_udp.py get 1001                   температура t1
    py ut_udp.py get 2001                   мощность zone1
    py ut_udp.py get 4001                   версия прошивки
    py ut_udp.py par 21                     параметр меню P21
    py ut_udp.py par 1 24.5                 записать уставку P1 = 24.5
    py ut_udp.py beep 3                     писк варианта 3
    py ut_udp.py reboot                     перезагрузить плату

Ключи: --host IP (по умолчанию broadcast), --mac XX:.., --port 9071,
       --timeout 0.5, --retries 4, --seq N.
"""

import argparse
import random
import socket
import struct
import sys
import time

VERSION = "1.4"

ZP_MARK = 0x7D
ZP_LEN = 24

ZP_PING_REQ = 1
ZP_PING_ACK = 2
ZP_STARTED = 3
ZP_GET_PAR = 4
ZP_VAL_PAR = 5
ZP_NAN_PAR = 6
ZP_SET_PAR = 7
ZP_GET_VAR = 12
ZP_VAL_VAR = 13
ZP_SET_VAR = 14

ZT_ANY = 255
ZT_TERAESP = 10

ZF_ERR = 0x02

ERRS = {
    0: "ok",
    -1: "нет такого id",
    -2: "только чтение",
    -3: "только запись",
    -4: "вне диапазона",
    -5: "нельзя по состоянию",
    -6: "занято",
    -7: "неподдерживаемый тип",
    -8: "битые аргументы",
    -9: "внутренняя ошибка",
    -10: "значение недоступно",
}

BCAST = b"\xff" * 6
MY_MAC = bytes.fromhex("021122334455")   # MAC клиента (не должен совпадать с MAC платы)

TYPES = {1: "ping_req", 2: "ping_ack", 3: "started", 4: "get_par", 5: "val_par",
         6: "nan_par", 7: "set_par", 12: "get_var", 13: "val_var", 14: "set_var"}


def mac_str(mac):
    return ":".join("%02X" % b for b in mac)


def mac_bytes(s):
    if not s:
        return BCAST
    parts = s.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError("MAC должен быть 6 байт: " + s)
    return bytes(int(p, 16) for p in parts)


def make(pkt_type, id_, value=0.0, seq=0, flags=0, dst=BCAST, src=MY_MAC, dev=ZT_ANY, ver=0):
    return struct.pack("<BBBBB H f B 6s 6s", ZP_MARK, pkt_type, dev, ver, seq & 0xFF,
                       id_ & 0xFFFF, value, flags, dst, src)


def parse(data):
    if len(data) < ZP_LEN or data[0] != ZP_MARK:
        return None
    (mark, ptype, dev, ver, seq, id_, value, flags, dst, src) = struct.unpack("<BBBBB H f B 6s 6s", data[:ZP_LEN])
    return {"type": ptype, "dev": dev, "ver": ver, "seq": seq, "id": id_,
            "value": value, "flags": flags, "dst": dst, "src": src}


def open_sock(timeout=0.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(timeout)
    return s


def broadcast_targets():
    """Адресные broadcast всех локальных IPv4 (/24) + 255.255.255.255.

    Windows отправляет 255.255.255.255 через интерфейс с наименьшей метрикой -
    часто это виртуальный адаптер (Hyper-V/VMware), и пакет не доходит до LAN.
    Поэтому шлём ещё и направленный broadcast вида a.b.c.255 для каждого адреса.
    """
    targets = {"255.255.255.255"}
    ips = set()
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(res[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))          # пакет не отправляется, только маршрут
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    for ip in ips:
        parts = ip.split(".")
        if len(parts) != 4 or ip.startswith("127."):
            continue
        targets.add(".".join(parts[:3] + ["255"]))
    return sorted(targets)


def discover(sock, port, wait=1.5, host=None, tries=3):
    """Ping: broadcast, и адресно, если задан конкретный IP.

    Пакет отправляется несколько раз: одна посылка легко теряется, особенно
    если плата на слабом Wi-Fi.
    """
    specific = host and host not in ("255.255.255.255", "0.0.0.0")
    sock.settimeout(0.15)
    found = {}
    t0 = time.time()
    for k in range(tries):
        if specific:
            # задан конкретный адрес - спрашиваем только его
            sock.sendto(make(ZP_PING_REQ, 0, 0, 0, k, BCAST, MY_MAC), (host, port))
        else:
            # широковещательно по всем интерфейсам: 255.255.255.255 + a.b.c.255
            for j, target in enumerate(broadcast_targets()):
                sock.sendto(make(ZP_PING_REQ, 0, 0, 0, k * 8 + j, BCAST, MY_MAC), (target, port))
        time.sleep(0.12)
    while time.time() - t0 < wait:
        try:
            data, addr = sock.recvfrom(64)
        except socket.timeout:
            continue
        except OSError:
            continue
        p = parse(data)
        if p and p["type"] == ZP_PING_ACK:
            found[(addr[0], p["src"])] = (addr[0], p["src"], p["ver"] / 10.0, p["value"])
    return list(found.values())


def resolve_target(sock, port, host, mac, wait=1.5):
    """Найти плату: по адресу, по MAC или пингом.

    С --mac без --host сначала узнаём адрес этой платы пингом: команду нельзя
    отправлять в broadcast, иначе её выполнят все платы в сети.
    """
    specific = host and host not in ("255.255.255.255", "0.0.0.0")
    if mac and specific:
        return host, mac

    found = discover(sock, port, wait, host if specific else None)

    if mac:
        for ip, m, ver, up in found:
            if m == mac:
                return ip, mac
        print("плата с MAC %s не ответила на ping (ut_udp.py %s)" % (mac_str(mac), VERSION))
        print("  укажите адрес явно:")
        print("   ut_udp.py --host 192.168.1.18 --mac %s ..." % mac_str(mac))
        return None, None

    if not found:
        print("никто не ответил на ping (ut_udp.py %s)" % VERSION)
        print("  что проверить:")
        print("   1) P104 udp_control = 1 (по HTTP: /set?p=104&v=1)")
        print("   2) та же подсеть и нет блокировки входящего UDP (firewall)")
        print("   3) адрес и MAC платы можно задать явно:")
        print("        ut_udp.py --host 192.168.1.18 --mac D8:BF:C0:1A:FE:AD get 1001")
        return None, None

    if specific:
        for ip, m, ver, up in found:
            if ip == host:
                return ip, m
        print("по адресу %s никто не ответил" % host)
        return None, None

    if len(found) > 1:
        print("найдено несколько плат — укажите, с какой работать:")
        for ip, m, ver, up in found:
            print("   --host %-15s  MAC %s  v%.1f" % (ip, mac_str(m), ver))
        return None, None

    ip, m, ver, up = found[0]
    return ip, m


def call(sock, port, host, mac, pkt_type, id_, value=0.0, seq=1, retries=4, timeout=0.5):
    """Отправить запрос и дождаться ответа с тем же seq и id."""
    sock.settimeout(timeout)
    for _ in range(retries):
        sock.sendto(make(pkt_type, id_, value, seq, 0, mac, MY_MAC), (host, port))
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                data, addr = sock.recvfrom(64)
            except socket.timeout:
                break
            except OSError:
                break
            p = parse(data)
            if not p:
                continue
            if p["seq"] != (seq & 0xFF) or p["id"] != (id_ & 0xFFFF):
                continue
            if p["type"] in (ZP_VAL_VAR, ZP_VAL_PAR, ZP_NAN_PAR):
                return p
        seq = (seq + 1) & 0xFF
    return None


def show(p, what="", host="?"):
    if p is None:
        print("нет ответа от %s (udp_control? firewall? неверный MAC?)" % host)
        return 1
    if p["type"] == ZP_NAN_PAR or (p["flags"] & ZF_ERR):
        code = int(p["value"])
        print("%s: ошибка %d (%s)" % (what, code, ERRS.get(code, "?")))
        return 2
    print("%s: %.3f" % (what, p["value"]))
    return 0


def main():
    ap = argparse.ArgumentParser(description="TeraESP local UDP control (ZProtocol)")
    ap.add_argument("--host", default="255.255.255.255")
    ap.add_argument("--mac", default=None)
    ap.add_argument("--port", type=int, default=9071)
    ap.add_argument("--timeout", type=float, default=0.5)
    ap.add_argument("--retries", type=int, default=4)
    ap.add_argument("--seq", type=int, default=None)
    ap.add_argument("--listen", type=float, default=0, help="слушать пакеты N секунд")
    ap.add_argument("cmd", nargs="?", default="ping",
                    choices=["ping", "get", "set", "par", "beep", "reboot", "listen"])
    ap.add_argument("args", nargs="*")

    a = ap.parse_args()
    sock = open_sock(a.timeout)

    if a.cmd == "listen" or a.listen:
        secs = a.listen or float(a.args[0] if a.args else 5)
        sock.settimeout(0.5)
        t0 = time.time()
        while time.time() - t0 < secs:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            p = parse(data)
            if p:
                print("%s %s %s id=%d val=%.3f flags=0x%02X" %
                      (time.strftime("%H:%M:%S"), addr[0], TYPES.get(p["type"], p["type"]),
                       p["id"], p["value"], p["flags"]))
            else:
                txt = data.decode("utf-8", "replace").rstrip()
                if txt and not txt.startswith("Z"):
                    print("%s %s %s" % (time.strftime("%H:%M:%S"), addr[0], txt))
        return 0

    if a.cmd == "ping":
        found = discover(sock, a.port, 1.0, a.host)
        if not found:
            print("никто не ответил")
            return 1
        for ip, m, ver, up in found:
            print("%-15s %s  fw v%.1f" % (ip, mac_str(m), ver))
        return 0

    host, mac = resolve_target(sock, a.port, a.host, mac_bytes(a.mac) if a.mac else None)
    if mac is None:
        return 1

    seq = a.seq if a.seq is not None else random.randrange(1, 256)

    if a.cmd == "get":
        id_ = int(a.args[0]) if a.args else 0
        return show(call(sock, a.port, host, mac, ZP_GET_VAR, id_, 0, seq, a.retries, a.timeout),
                    "id %d" % id_, host)

    if a.cmd == "set":
        id_ = int(a.args[0])
        val = float(a.args[1])
        return show(call(sock, a.port, host, mac, ZP_SET_VAR, id_, val, seq, a.retries, a.timeout),
                    "id %d = %g" % (id_, val), host)

    if a.cmd == "par":
        p = int(a.args[0])
        if len(a.args) > 1:
            val = float(a.args[1])
            return show(call(sock, a.port, host, mac, ZP_SET_PAR, p, val, seq, a.retries, a.timeout),
                        "P%d = %g" % (p, val), host)
        return show(call(sock, a.port, host, mac, ZP_GET_PAR, p, 0, seq, a.retries, a.timeout),
                    "P%d" % p, host)

    if a.cmd == "beep":
        n = float(a.args[0]) if a.args else 0
        return show(call(sock, a.port, host, mac, ZP_SET_VAR, 9001, n, seq, a.retries, a.timeout),
                    "beep %g" % n, host)

    if a.cmd == "reboot":
        return show(call(sock, a.port, host, mac, ZP_SET_VAR, 9002, 0, seq, a.retries, a.timeout),
                    "reboot", host)

    return 1


if __name__ == "__main__":
    sys.exit(main())
