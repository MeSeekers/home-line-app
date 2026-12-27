import asyncio, json, os, struct, threading, uuid as uuidlib
import websockets
from websockets.asyncio.server import serve

UUID_BYTES = uuidlib.UUID(os.environ["VLESS_UUID"]).bytes
PORT = int(os.environ.get("PORT", "8000"))

# --- URnetwork device (lazy, thread-safe) ---
_device = None
_ctx = None
_lock = threading.Lock()
def get_device():
    global _device, _ctx
    with _lock:
        if _device is None:
            os.environ["URNETWORK_CLIENT_JWT"] = os.environ["UR_JWT"]
            os.environ.setdefault("URNETWORK_INSTANCE_ID", os.environ.get("UR_INSTANCE", str(uuidlib.uuid4())))
            from client import local_device
            _ctx = local_device(connect=False)
            _device = _ctx.__enter__()
            from urnetwork import raw
            loc = os.environ.get("UR_LOCATION", '{"connect_location_id":{"best_available":true}}')
            raw.urnet_device_set_connect_location(_device.handle, loc.encode())
            print("device ready", flush=True)
        return _device

def parse_vless(data):
    if len(data) < 24 or data[0] != 0:
        return None
    if data[1:17] != UUID_BYTES:
        return None
    i = 17
    addon = data[i]; i += 1 + addon
    cmd = data[i]; i += 1
    if cmd != 1:
        return None
    port = struct.unpack(">H", data[i:i+2])[0]; i += 2
    atyp = data[i]; i += 1
    if atyp == 1:
        addr = ".".join(str(b) for b in data[i:i+4]); i += 4
    elif atyp == 2:
        ln = data[i]; i += 1
        addr = data[i:i+ln].decode(); i += ln
    elif atyp == 3:
        import ipaddress
        addr = str(ipaddress.IPv6Address(data[i:i+16])); i += 16
    else:
        return None
    return addr, port, data[i:]

async def handle(ws):
    try:
        first = await asyncio.wait_for(ws.recv(), 30)
    except Exception:
        return
    if isinstance(first, str):
        first = first.encode()
    parsed = parse_vless(first)
    if not parsed:
        await ws.close()
        return
    addr, port, payload = parsed
    loop = asyncio.get_running_loop()
    try:
        device = await loop.run_in_executor(None, get_device)
        conn = await loop.run_in_executor(None, lambda: device.dial("tcp", f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}", timeout_millis=8000))
        print("dial ok", addr, port, flush=True)
    except Exception as e:
        print("dial fail", addr, port, e, flush=True)
        await ws.close()
        return
    await ws.send(bytes([0, 0]))
    if payload:
        await loop.run_in_executor(None, conn.write, payload)
    async def ws_to_conn():
        try:
            async for msg in ws:
                if isinstance(msg, str):
                    msg = msg.encode()
                await loop.run_in_executor(None, conn.write, msg)
        except Exception:
            pass
        finally:
            try: conn.close_write()
            except Exception: pass
    async def conn_to_ws():
        try:
            while True:
                r = await loop.run_in_executor(None, conn.read)
                if r.data:
                    await ws.send(r.data)
                if r.eof:
                    break
        except Exception:
            pass
        finally:
            try: await ws.close()
            except Exception: pass
    await asyncio.gather(ws_to_conn(), conn_to_ws(), return_exceptions=True)
    try: conn.close()
    except Exception: pass

async def process_request(connection, request):
    if request.path in ("/", "/health"):
        return connection.respond(200, "ok\n")
    if request.path.startswith("/pin"):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(request.path).query)
        if q.get("t", [""])[0] != os.environ.get("PIN_TOKEN", ""):
            return connection.respond(403, "no\n")
        cid = q.get("client_id", [""])[0]
        loop = asyncio.get_running_loop()
        def setloc():
            device = get_device()
            from urnetwork import raw
            if cid == "us":
                loc = {"connect_location_id": {"location_id": "018bab1d-60e8-27a7-3757-6b11fd7e747c"}}
            else:
                loc = {"connect_location_id": {"client_id": cid}}
            raw.urnet_device_set_connect_location(device.handle, json.dumps(loc).encode())
            return "pinned " + cid + "\n"
        try:
            out = await loop.run_in_executor(None, setloc)
            return connection.respond(200, out)
        except Exception as e:
            return connection.respond(502, f"pin failed: {e}\n")
    if request.path == "/exit":
        loop = asyncio.get_running_loop()
        def probe():
            device = get_device()
            conn = device.dial_tls("tcp", "api.ipify.org:443", server_name="api.ipify.org", next_protos=["http/1.1"], timeout_millis=60000)
            conn.write(b"GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
            data = b""
            while True:
                r = conn.read()
                data += r.data
                if r.eof:
                    break
            return data.decode(errors="replace")
        try:
            out = await loop.run_in_executor(None, probe)
            return connection.respond(200, out[-200:] + "\n")
        except Exception as e:
            return connection.respond(502, f"exit probe failed: {e}\n")
    return None

# --- auto patrol: only residential exits, else no connection ---
def _probe_ip(device):
    conn = device.dial_tls("tcp", "api.ipify.org:443", server_name="api.ipify.org", next_protos=["http/1.1"], timeout_millis=30000)
    conn.write(b"GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        r = conn.read(); data += r.data
        if r.eof: break
    import re
    m = re.search(rb'"ip":"([\d.]+)"', data)
    return m.group(1).decode() if m else None

def _ip_clean(ip):
    import urllib.request
    info = json.load(urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=countryCode,isp,proxy,hosting", timeout=20))
    return info.get("countryCode") == "US" and not info.get("hosting") and not info.get("proxy"), info

def _pin(device, cid):
    from urnetwork import raw
    loc = {"connect_location_id": {"client_id": cid}}
    raw.urnet_device_set_connect_location(device.handle, json.dumps(loc).encode())

def _providers():
    import urllib.request
    body = json.dumps({"specs": [{"location_id": "018bab1d-60e8-27a7-3757-6b11fd7e747c"}], "count": 60, "rank_mode": "quality"}).encode()
    req = urllib.request.Request("https://api.bringyour.com/network/find-providers2", data=body,
        headers={"Authorization": "Bearer " + os.environ["UR_JWT"], "Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=30))
    provs = r.get("providers", [])
    provs.sort(key=lambda p: -p.get("estimated_bytes_per_second", 0))
    return [p["client_id"] for p in provs if p.get("client_id")]

def _patrol():
    import time
    fails = 0
    while True:
        time.sleep(600)
        try:
            device = get_device()
            ip = _probe_ip(device)
            clean, info = _ip_clean(ip) if ip else (False, {})
            print("patrol", ip, info, flush=True)
            if clean:
                fails = 0; continue
            fails += 1
            if fails < 2: continue
        except Exception as e:
            print("patrol err", e, flush=True); fails += 1
            if fails < 2: continue
        # rescreen
        found = False
        try:
            for cid in _providers()[:40]:
                try:
                    _pin(device, cid); time.sleep(4)
                    ip = _probe_ip(device)
                    if not ip: continue
                    clean, info = _ip_clean(ip)
                    print("try", cid, ip, info, flush=True)
                    if clean:
                        print("patrol pinned clean", cid, ip, flush=True)
                        found = True; fails = 0; break
                except Exception as e:
                    print("try err", e, flush=True)
        except Exception as e:
            print("rescreen err", e, flush=True)
        if not found:
            _pin(device, "00000000-0000-0000-0000-000000000000")
            print("patrol: no clean residential exit, disconnected", flush=True)
            fails = 0

async def main():
    from concurrent.futures import ThreadPoolExecutor
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=200))
    threading.Thread(target=lambda: __import__("time").sleep(1) or get_device(), daemon=True).start()
    threading.Thread(target=_patrol, daemon=True).start()
    async with serve(handle, "0.0.0.0", PORT, process_request=process_request, max_size=None, ping_interval=20, ping_timeout=20):
        print("listening", PORT, flush=True)
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())
