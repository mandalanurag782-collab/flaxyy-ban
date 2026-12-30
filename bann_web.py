#!/usr/bin/env python3
import os
import time
import json
import random
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, request, jsonify

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

AES_KEY = b'4>!?DMF*4U+:T$.4'
AES_IV  = b'tru1*eN!tIC.b}j~'
CLIENT_VERSION = "1.135.3"
RELEASE_VERSION = "OB56"
REGION_DEFAULT = "IND"
GETLOGIN_HOST_IND = "client.ind.freefiremobile.com"
GETLOGIN_HOST_OTHER = "clientbp.ggpolarbear.com"
MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
INSPECT_URL = "https://100067.connect.garena.com/oauth/token/inspect"

FIELD_94 = "KqsHT5MBY79p5BkHU7gXnLO87Dnz2DCdyFER7oFJSwOmfsO3zITK/+eGJM47v9GpPcyWg/jWyaRFNaZEYntv66Fc2Z3HCaCUDjfSIjgpB1XCUrdC"

FIELD_108_HEX = (
    "474752450101010071020000b71a36d81e6c85948ec6d11e28c3c95d2cc7b43d33face8e41"
    "6473efe9adb8801e96e4c9a4f6bb2ade2e535afca479cad8d5eb3847b4bbf6b43dde8389"
    "00f3e34874c12603ffbe82b5c8a542aad4900986c4a9c87c8d5beeedacc3ff8ec5a8ea69"
    "a255ef8b4b960acf83bb15750798d9ea59f601bf0a13e7f2724ce926ad3b5db819978e56"
    "e12b2fa8a0966828fe242c62417e287fbe4501148b064a25e47fcb34566f656a732d3290"
    "80a35ff3cf4428699b4d7deaccd2b65a1291fea201e7f14a97ec298c424e45c6655d39f7"
    "8de51bc0b8e62c771bb604ebcab4223536a87c08d368fe8c9a3fb3f3a6f41724a0935ca0"
    "c9a1205be59444197cc269a7a440aa11978a3b0b7cab25795350e721386938c0d9e63b83"
    "0db73a77be5df80a2c9cb4f2f6efac24d86f4c404df729cf985e09e1d4df7e24fcd5003e"
    "8e79367d8e16630b36a2485fae2d42df8b828b573df4b9ed3a1af671e8de6add92041fa6"
    "7a4f7f1ce2c7a1409f9c0e69183c49c4c722806c9822ffd022d4ac4a9b0dd5708c3250"
    "02a05726f96297e8f1e32cce4a3f8bf7b56cb17d02d1e62b2047ffac74adbb7f5cafb118"
    "108b7538a6561b8f87594f5480c9561e7a594cd8f4cb1b8abaa198ee175c7a28e7658d67"
    "fea0c782a1c281d4c7b5a61511d3f80007bda0e61319ced80a150e99dde76be294751198"
    "cb7e065d4a54ddfbc6783d339689a3fedeb3d7ecda364780ed44e9cba0acd48d85e5210c"
    "b7f4cf44ea585def989d43897481a2271fa4f13296bf2944afd810cce29e0bfba569a299"
    "4991e9d9dd0f3ddc34484a3bff4bcdc8ef58e971eb207836ace8d4ae137717792938206e"
    "a07d3f534583cb4b69dfe30d025ece5bf8afb4797628513800098aff10a4a382ae521c38"
    "84149ae45e1d0b977a7b2676ce31eb627033a8a64fd9469e1b6ccadbd9"
)


def write_varint(value):
    out = []
    while value > 127:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def write_varint_field(field_num, value):
    return write_varint((field_num << 3) | 0) + write_varint(value)


def write_string_field(field_num, value):
    b = value.encode("utf-8")
    return write_varint((field_num << 3) | 2) + write_varint(len(b)) + b


def write_bytes_field(field_num, value):
    return write_varint((field_num << 3) | 2) + write_varint(len(value)) + value


def assemble_proto(fields):
    data = bytearray()
    for k, v in fields.items():
        if isinstance(v, bool):
            data.extend(write_varint_field(k, 1 if v else 0))
        elif isinstance(v, int):
            data.extend(write_varint_field(k, v))
        elif isinstance(v, str):
            data.extend(write_string_field(k, v))
        elif isinstance(v, bytes):
            data.extend(write_bytes_field(k, v))
    return bytes(data)


def read_varint(data, offset):
    result, shift = 0, 0
    while True:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, offset


def parse_proto(data):
    result, offset = {}, 0
    while offset < len(data):
        try:
            tag, offset = read_varint(data, offset)
        except Exception:
            break
        field_num, wire_type = tag >> 3, tag & 7
        try:
            if wire_type == 0:
                result[field_num], offset = read_varint(data, offset)
            elif wire_type == 2:
                length, offset = read_varint(data, offset)
                val = data[offset:offset + length]
                offset += length
                try:
                    result[field_num] = val.decode("utf-8")
                except Exception:
                    result[field_num] = val.hex()
            else:
                break
        except Exception:
            break
    return result


def aes_encrypt(plain):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


def random_open_id():
    return "".join(random.choices("0123456789abcdef", k=32))


def inspect_access_token(session, token):
    try:
        resp = session.get(INSPECT_URL, params={"token": token}, timeout=20)
        if resp.status_code != 200:
            return None
        data = resp.json()
        d = data.get("data", data)
        return {
            "uid": d.get("uid"),
            "open_id": d.get("open_id"),
            "platform": d.get("main_active_platform") or d.get("platform") or 4,
            "raw": data,
        }
    except Exception:
        return None


def build_major_login_payload(access_token, open_id, region, platform=4):
    return {
        3: time.strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire",
        5: 1,
        7: CLIENT_VERSION,
        8: "Android OS 13 / API-33 (TP1A.220624.014/00WW_3_39R)",
        9: "Handheld",
        10: "45412",
        11: "WIFI",
        12: 1280,
        13: 720,
        14: "360",
        15: "ARM64 FP ASIMD AES | 2352 | 8",
        16: 5460,
        17: "Mali-G610",
        18: "OpenGL ES 3.2 v1.g18p0-01eac0.b33b817028390e264da1d545106aea44",
        19: "Google|5ac7e8a5-a5d9-4fd7-92d9-4e7a63e49874",
        20: "45.43.32.136",
        21: "en",
        22: open_id,
        23: str(platform),
        24: "Handheld",
        25: "Nokia Nokia G10",
        26: region.upper(),
        29: access_token,
        30: 1,
        41: "45412",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 28294,
        61: 25314,
        62: 2268,
        64: 25442,
        65: 28294,
        66: 25442,
        67: 28294,
        70: platform,
        73: 1,
        74: "/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/lib/arm64",
        76: 3,
        77: "c36f629f511d029e451d306176defc22|/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/base.apk",
        78: 3,
        79: 2,
        81: "64",
        83: "2019121492",
        85: 3,
        86: "OpenGLES2",
        87: 8191,
        88: 4,
        92: 3394,
        93: "android",
        94: FIELD_94.encode("utf-8"),
        95: 2000000,
        96: '{"cur_rate":[30,45,60],"support_etc2":false}',
        97: 1,
        98: 1,
        99: str(platform),
        100: str(platform),
        102: b"",
        104: 33603,
        105: 1,
        106: "https://dl.cdn.freefiremobile.com/live/ABHotUpdates/"
             "|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/"
             "|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.4ef81b4991eb0446",
        108: bytes.fromhex(FIELD_108_HEX),
    }


def send_major_login(session, access_token, open_id, region, platform=4):
    plain = assemble_proto(build_major_login_payload(access_token, open_id, region, platform))
    encrypted = aes_encrypt(plain)
    headers = {
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Content-Length": str(len(encrypted)),
    }
    resp = session.post(MAJOR_LOGIN_URL, data=encrypted, headers=headers, timeout=30, verify=False)
    if resp.status_code != 200:
        raise Exception(f"MajorLogin HTTP {resp.status_code}")
    PROTOBUF_OFFSET = 64
    if len(resp.content) <= PROTOBUF_OFFSET:
        raise Exception("MajorLogin response too short")
    return parse_proto(resp.content[PROTOBUF_OFFSET:])


def build_getlogindata_payload(token, open_id, region, platform=4):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return {
        3: now,
        4: "free fire",
        5: 1,
        7: CLIENT_VERSION,
        8: "0000000000000000",
        9: "02:00:00:00:00:00",
        10: "00000",
        11: "NONE",
        12: 9999,
        13: 9999,
        14: "9999",
        15: "FakeCPU | 0 | 0",
        16: 0,
        17: "FakeGPU X000",
        18: "OpenGL ES 0.0",
        19: "FakeBrand|00000000-0000-0000-0000-000000000000",
        20: "0.0.0.0",
        21: "xx",
        22: open_id,
        23: str(platform),
        24: "FakeHandheld",
        25: "FakeDeviceModel",
        26: region.upper(),
        29: token,
        30: 1,
        41: "00000",
        42: "NONE",
        57: "00000000000000000000000000000000",
        60: 0, 61: 0, 62: 0, 64: 0, 65: 0, 66: 0, 67: 0, 73: 0,
        74: "/data/app/com.garena.game.ffi-FAKE====================/lib/arm64",
        76: 0,
        77: "00000000000000000000000000000000|/data/app/com.garena.game.ffi-FAKE====================/base.apk",
        78: 0, 79: 0, 81: "00", 83: "0000000000",
        85: 0, 86: "OpenGLES0", 87: 0, 88: 0,
        90: "FakeCity", 91: "XX", 92: 0, 93: "invalid", 94: "",
        95: 0, 96: '{"cur_rate":null,"support_etc2":false}',
        97: 0, 98: 0,
        99: "0",
        100: str(platform),
        102: b"",
        104: 0, 105: 0,
        106: "https://invalid.invalid/|https://invalid.invalid/|00000000000000000000000000000000",
        107: "0.0000000000000000",
        108: bytes.fromhex(FIELD_108_HEX),
    }


def send_getlogindata(session, token, open_id, region, platform=4):
    plain = assemble_proto(build_getlogindata_payload(token, open_id, region, platform))
    encrypted = aes_encrypt(plain)
    host = GETLOGIN_HOST_IND if region.upper() == "IND" else GETLOGIN_HOST_OTHER
    url = f"https://{host}/GetLoginData"
    headers = {
        "Host": host,
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {token}",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/octet-stream",
        "X-Unity-Version": "2022.3.47f1",
    }
    resp = session.post(url, headers=headers, data=encrypted, verify=False, timeout=30)
    return resp.status_code, resp.content


def detect_ban(status, content, parsed):
    if status in (401, 403):
        return True, f"HTTP {status} - token rejected / banned"
    if status == 200:
        if not content or len(content) < 10:
            return True, "Empty GetLoginData response"
        if isinstance(parsed, dict):
            if not parsed.get(1) and not parsed.get(4):
                return True, "No account_uid / account_name in response"
        return False, "Account appears active"
    return True, f"HTTP {status} - unknown / banned"


def _platform_result(platform, status, content, used_jwt=False):
    parsed = {}
    if status == 200 and content and len(content) > 10:
        parsed = parse_proto(content)
        if parsed.get(1) or parsed.get(4):
            banned, reason = detect_ban(status, content, parsed)
            return {
                "platform": platform,
                "status": status,
                "ok": True,
                "banned": banned,
                "reason": reason,
                "parsed": parsed,
                "used_jwt": used_jwt,
            }
    return {"platform": platform, "status": status, "ok": False, "parsed": parsed}


def _try_platform_access(token, open_id, region, platform):
    s = requests.Session()
    s.verify = False
    jwt = None
    try:
        login = send_major_login(s, token, open_id, region, platform)
        jwt_raw = login.get(8)
        if isinstance(jwt_raw, bytes):
            jwt_raw = jwt_raw.decode("utf-8", errors="ignore")
        if jwt_raw and str(jwt_raw).startswith("eyJ"):
            jwt = str(jwt_raw)
    except Exception:
        pass
    try:
        status, content = send_getlogindata(s, jwt or token, open_id, region, platform)
    except Exception as e:
        return {"platform": platform, "status": None, "ok": False, "error": str(e)}
    return _platform_result(platform, status, content, used_jwt=bool(jwt))


def _try_platform_plain(token, open_id, region, platform):
    s = requests.Session()
    s.verify = False
    try:
        status, content = send_getlogindata(s, token, open_id, region, platform)
    except Exception as e:
        return {"platform": platform, "status": None, "ok": False, "error": str(e)}
    return _platform_result(platform, status, content, used_jwt=False)


def run_flow(token, open_id, region, platforms, use_major_login, preferred=None):
    worker = _try_platform_access if use_major_login else _try_platform_plain
    results = []
    with ThreadPoolExecutor(max_workers=min(5, max(1, len(platforms)))) as ex:
        future_map = {ex.submit(worker, token, open_id, region, p): p for p in platforms}
        for fut in as_completed(future_map):
            p = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"platform": p, "status": None, "ok": False, "error": str(e)})

    oks = [r for r in results if r.get("ok")]
    best = None
    if oks:
        if preferred is not None:
            pref = [r for r in oks if r.get("platform") == preferred]
            if pref:
                best = pref[0]
        if best is None:
            best = sorted(oks, key=lambda r: r.get("platform") or 99)[0]

    tried = sorted(
        [{"platform": r.get("platform"), "status": r.get("status"), "ok": bool(r.get("ok"))} for r in results],
        key=lambda x: x["platform"] or 0,
    )

    if best:
        return {
            "ok": True,
            "platform": best["platform"],
            "banned": best["banned"],
            "reason": best["reason"],
            "parsed": best["parsed"],
            "tried": tried,
        }
    return {"ok": False, "tried": tried}


app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "flaxxy-ban"})


@app.post("/api/ban")
def api_ban():
    payload = request.get_json(silent=True) or {}
    ttype = str(payload.get("type") or "access").lower()
    token = str(payload.get("token") or "").strip()
    region = str(payload.get("region") or REGION_DEFAULT).strip().upper()[:3] or REGION_DEFAULT

    if ttype not in ("access", "jwt"):
        return jsonify({"success": False, "status": "ERROR", "reason": "Invalid token type"}), 400
    if not token:
        return jsonify({"success": False, "status": "ERROR", "reason": "Token required"}), 400
    if len(token) > 4096:
        return jsonify({"success": False, "status": "ERROR", "reason": "Token too long"}), 400

    started = time.time()
    session = requests.Session()
    session.verify = False

    try:
        if ttype == "access":
            info = inspect_access_token(session, token)
            if not info or not info.get("open_id"):
                return jsonify({
                    "success": False,
                    "status": "ERROR",
                    "token_type": "access",
                    "reason": "Inspect failed - invalid or expired access token",
                    "elapsed": round(time.time() - started, 2),
                })

            open_id = info["open_id"]
            preferred = int(info.get("platform") or 4)
            platforms = [preferred] + [p for p in range(1, 10) if p != preferred]
            flow = run_flow(token, open_id, region, platforms, use_major_login=True, preferred=preferred)

            if flow["ok"]:
                parsed = flow["parsed"]
                banned = flow["banned"]
                return jsonify({
                    "success": True,
                    "status": "BANNED" if banned else "ACTIVE",
                    "banned": banned,
                    "reason": flow["reason"],
                    "token_type": "access",
                    "platform": flow["platform"],
                    "open_id": open_id,
                    "uid": parsed.get(1),
                    "name": parsed.get(4),
                    "region": parsed.get(3),
                    "online_ip": parsed.get(14),
                    "chat_ip": parsed.get(32),
                    "tried": flow["tried"],
                    "elapsed": round(time.time() - started, 2),
                })

            statuses = [t.get("status") for t in flow["tried"] if t.get("status")]
            status_str = "BANNED" if any(s in (401, 403) for s in statuses) else "UNKNOWN / FAILED"
            return jsonify({
                "success": False,
                "status": status_str,
                "banned": status_str == "BANNED",
                "reason": "All platforms failed",
                "token_type": "access",
                "open_id": open_id,
                "tried": flow["tried"],
                "elapsed": round(time.time() - started, 2),
            })

        else:
            open_id = random_open_id()
            platforms = list(range(1, 10))
            flow = run_flow(token, open_id, region, platforms, use_major_login=False, preferred=None)

            if flow["ok"]:
                parsed = flow["parsed"]
                banned = flow["banned"]
                return jsonify({
                    "success": True,
                    "status": "BANNED" if banned else "ACTIVE",
                    "banned": banned,
                    "reason": flow["reason"],
                    "token_type": "jwt",
                    "platform": flow["platform"],
                    "open_id": open_id,
                    "uid": parsed.get(1),
                    "name": parsed.get(4),
                    "region": parsed.get(3),
                    "online_ip": parsed.get(14),
                    "chat_ip": parsed.get(32),
                    "tried": flow["tried"],
                    "elapsed": round(time.time() - started, 2),
                })

            statuses = [t.get("status") for t in flow["tried"] if t.get("status")]
            status_str = "BANNED" if any(s in (401, 403) for s in statuses) else "UNKNOWN / FAILED"
            return jsonify({
                "success": False,
                "status": status_str,
                "banned": status_str == "BANNED",
                "reason": "All platforms failed",
                "token_type": "jwt",
                "open_id": open_id,
                "tried": flow["tried"],
                "elapsed": round(time.time() - started, 2),
            })

    except Exception as e:
        return jsonify({
            "success": False,
            "status": "ERROR",
            "reason": f"Server error: {e}",
            "elapsed": round(time.time() - started, 2),
        }), 500


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FLAXY BAN — Free Fire Ban Engine</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@600;800;900&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{min-height:100%}
  body{
    background:#05060a;
    color:#e8eaf2;
    font-family:'Inter',system-ui,-apple-system,sans-serif;
    min-height:100vh;
    display:flex;
    flex-direction:column;
    align-items:center;
    padding-bottom:28px;
    position:relative;
    overflow-x:hidden;
  }
  body::before{
    content:"";
    position:fixed;inset:0;
    background:
      radial-gradient(900px 420px at 50% -10%, rgba(245,197,66,.16), transparent 60%),
      radial-gradient(700px 380px at 85% 10%, rgba(255,59,92,.12), transparent 65%),
      radial-gradient(800px 500px at 10% 90%, rgba(90,120,255,.08), transparent 70%);
    pointer-events:none;
    z-index:0;
  }
  body::after{
    content:"";
    position:fixed;inset:0;
    background-image:
      linear-gradient(rgba(255,255,255,.018) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,.018) 1px, transparent 1px);
    background-size:44px 44px;
    mask-image:radial-gradient(circle at 50% 30%, #000 0%, transparent 78%);
    pointer-events:none;
    z-index:0;
  }
  .wrap{position:relative;z-index:1;width:100%;display:flex;flex-direction:column;align-items:center}

  header{padding:34px 18px 6px;text-align:center;width:100%}
  .brand{display:inline-flex;align-items:center;gap:13px}
  .logo{
    width:50px;height:50px;border-radius:15px;
    display:grid;place-items:center;
    font-family:'Orbitron';font-weight:900;font-size:23px;color:#120d04;
    background:linear-gradient(135deg,#ffd66b 0%,#ff8a3d 55%,#ff3b5c 100%);
    box-shadow:0 0 26px rgba(255,140,60,.42), inset 0 1px 0 rgba(255,255,255,.5);
  }
  .brand h1{
    font-family:'Orbitron';font-weight:900;
    font-size:clamp(23px,6vw,36px);
    letter-spacing:.16em;
    background:linear-gradient(135deg,#fff 0%,#ffd66b 45%,#ff8a3d 100%);
    -webkit-background-clip:text;background-clip:text;color:transparent;
    line-height:1;
  }
  .brand p{
    font-size:10px;letter-spacing:.34em;text-transform:uppercase;
    color:#878ca4;margin-top:6px;font-weight:600;
  }
  .ribbon{
    margin-top:14px;display:inline-flex;align-items:center;gap:8px;
    padding:6px 14px;border-radius:999px;
    background:rgba(255,255,255,.035);
    border:1px solid rgba(255,255,255,.07);
    font-size:10px;letter-spacing:.2em;text-transform:uppercase;color:#a6abc2;font-weight:600;
  }
  .dot{width:6px;height:6px;border-radius:50%;background:#3ee08a;box-shadow:0 0 10px #3ee08a;animation:pulse 1.8s ease-in-out infinite}
  @keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.8)}}

  .card{
    width:min(720px,calc(100% - 28px));
    margin-top:22px;
    background:rgba(15,17,26,.72);
    backdrop-filter:blur(16px);
    -webkit-backdrop-filter:blur(16px);
    border:1px solid rgba(255,255,255,.075);
    border-radius:20px;
    padding:22px;
    box-shadow:0 24px 70px rgba(0,0,0,.6), inset 0 1px 0 rgba(255,255,255,.05);
  }

  .tabs{display:flex;gap:5px;padding:5px;border-radius:14px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.05)}
  .tab{
    flex:1;padding:12px 8px;border:none;border-radius:10px;cursor:pointer;
    background:transparent;color:#9aa0b8;
    font-family:'Inter';font-weight:600;font-size:12.5px;letter-spacing:.09em;text-transform:uppercase;
    transition:all .2s ease;
  }
  .tab:hover{color:#d7dbea}
  .tab.active{
    background:linear-gradient(135deg,#ffd66b,#ff8a3d);
    color:#150f05;
    box-shadow:0 8px 22px rgba(255,140,60,.28);
  }

  .field{margin-top:18px}
  label{display:block;font-size:10.5px;letter-spacing:.2em;text-transform:uppercase;color:#878ca4;margin-bottom:8px;font-weight:600}
  textarea{
    width:100%;min-height:96px;resize:vertical;
    background:#0a0c14;border:1px solid rgba(255,255,255,.09);
    border-radius:13px;padding:13px 14px;color:#e8eaf2;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;line-height:1.55;
    outline:none;transition:border-color .2s, box-shadow .2s;
  }
  textarea:focus{border-color:rgba(255,214,107,.55);box-shadow:0 0 0 3px rgba(255,214,107,.12)}
  textarea::placeholder{color:#525770}

  .row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  @media (max-width:560px){.row{grid-template-columns:1fr}}

  select{
    width:100%;padding:13px 14px;border-radius:13px;
    background:#0a0c14;border:1px solid rgba(255,255,255,.09);
    color:#e8eaf2;font-family:'Inter';font-size:13px;font-weight:600;
    outline:none;cursor:pointer;appearance:none;
    background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='12' height='8'><path d='M1 1l5 5 5-5' fill='none' stroke='%23878ca4' stroke-width='2' stroke-linecap='round'/></svg>");
    background-repeat:no-repeat;background-position:right 14px center;
  }
  select:focus{border-color:rgba(255,214,107,.55);box-shadow:0 0 0 3px rgba(255,214,107,.12)}

  .btn{
    width:100%;margin-top:20px;padding:16px;border:none;border-radius:14px;cursor:pointer;
    font-family:'Orbitron';font-weight:800;font-size:13px;letter-spacing:.18em;text-transform:uppercase;
    color:#150f05;
    background:linear-gradient(135deg,#ffd66b 0%,#ff8a3d 52%,#ff3b5c 100%);
    box-shadow:0 12px 32px rgba(255,110,70,.3);
    transition:transform .15s ease, box-shadow .2s ease, filter .2s ease;
    display:flex;align-items:center;justify-content:center;gap:10px;
  }
  .btn:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 16px 40px rgba(255,110,70,.42);filter:brightness(1.05)}
  .btn:active:not(:disabled){transform:translateY(0) scale(.995)}
  .btn:disabled{opacity:.6;cursor:progress}
  .spinner{
    width:15px;height:15px;border-radius:50%;
    border:2px solid rgba(0,0,0,.25);border-top-color:#150f05;
    animation:spin .7s linear infinite;
  }
  @keyframes spin{to{transform:rotate(360deg)}}

  .hint{margin-top:11px;font-size:11px;color:#5d6279;text-align:center;letter-spacing:.04em}

  .result{display:none;margin-top:20px;padding-top:20px;border-top:1px solid rgba(255,255,255,.07)}
  .result.show{display:block;animation:fadeUp .3s ease}
  @keyframes fadeUp{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}

  .res-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
  .pill{
    padding:9px 18px;border-radius:999px;
    font-family:'Orbitron';font-weight:800;font-size:11.5px;letter-spacing:.16em;
  }
  .pill.banned{background:rgba(255,59,92,.14);color:#ff5c7a;border:1px solid rgba(255,59,92,.38);box-shadow:0 0 26px rgba(255,59,92,.2)}
  .pill.active{background:rgba(46,213,115,.12);color:#3ee08a;border:1px solid rgba(46,213,115,.34)}
  .pill.unknown{background:rgba(255,214,107,.12);color:#ffd66b;border:1px solid rgba(255,214,107,.34)}
  .pill.error{background:rgba(140,150,180,.12);color:#9aa0b8;border:1px solid rgba(140,150,180,.28)}
  .res-sub{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:#7d839a;font-weight:600}

  .reason{margin-top:13px;font-size:13.5px;color:#c3c8dc;line-height:1.55}

  .kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:15px}
  .item{background:rgba(255,255,255,.032);border:1px solid rgba(255,255,255,.06);border-radius:12px;padding:11px 13px}
  .item .k{font-size:9.5px;letter-spacing:.18em;text-transform:uppercase;color:#787e96;font-weight:600}
  .item .v{font-size:13px;color:#e8eaf2;font-weight:600;margin-top:4px;word-break:break-all;font-family:ui-monospace,monospace}

  .tried{margin-top:13px;font-size:11.5px;color:#6f7590;letter-spacing:.04em}

  footer{margin-top:26px;font-size:10.5px;letter-spacing:.24em;text-transform:uppercase;color:#4f5468;font-weight:600;text-align:center;padding:0 16px}
  footer b{color:#ff8a3d;font-weight:700}
</style>
</head>
<body>
<div class="wrap">

  <header>
    <div class="brand">
      <div class="logo">F</div>
      <div style="text-align:left">
        <h1>FLAXY BAN</h1>
        <p>Free Fire Ban Engine</p>
      </div>
    </div>
    <div class="ribbon"><span class="dot"></span> Engine Online</div>
  </header>

  <div class="card">
    <div class="tabs">
      <button class="tab active" data-mode="access">Access Token</button>
      <button class="tab" data-mode="jwt">JWT Token</button>
    </div>

    <div class="field">
      <label id="tokenLabel">Access Token</label>
      <textarea id="tokenInput" placeholder="Paste access token (eyJ...)" spellcheck="false" autocomplete="off"></textarea>
    </div>

    <div class="row" style="margin-top:14px">
      <div>
        <label>Region</label>
        <select id="region">
          <option value="IND" selected>IND — India</option>
          <option value="BD">BD — Bangladesh</option>
          <option value="PK">PK — Pakistan</option>
          <option value="SG">SG — Singapore</option>
          <option value="MY">MY — Malaysia</option>
          <option value="ID">ID — Indonesia</option>
          <option value="TH">TH — Thailand</option>
          <option value="VN">VN — Vietnam</option>
          <option value="PH">PH — Philippines</option>
          <option value="BR">BR — Brazil</option>
          <option value="US">US — United States</option>
          <option value="LK">LK — Sri Lanka</option>
          <option value="NP">NP — Nepal</option>
        </select>
      </div>
      <div>
        <label>Engine</label>
        <select id="engine" disabled>
          <option>MajorLogin + GetLoginData</option>
        </select>
      </div>
    </div>

    <button class="btn" id="runBtn">RUN BAN</button>
    <p class="hint">Free instance — first request may take up to 50s to spin up.</p>

    <div class="result" id="result"></div>
  </div>

  <footer>Developed by <b>Flaxy</b></footer>
</div>

<script>
  const tabs = document.querySelectorAll('.tab');
  let mode = 'access';

  tabs.forEach(t => t.addEventListener('click', () => {
    tabs.forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    mode = t.dataset.mode;
    const lbl = document.getElementById('tokenLabel');
    const inp = document.getElementById('tokenInput');
    if (mode === 'access') {
      lbl.textContent = 'Access Token';
      inp.placeholder = 'Paste access token (eyJ...)';
    } else {
      lbl.textContent = 'JWT Token';
      inp.placeholder = 'Paste JWT token (eyJ...)';
    }
  }));

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function render(d, secs) {
    const res = document.getElementById('result');
    let cls = 'unknown';
    if (d.status === 'BANNED') cls = 'banned';
    else if (d.status === 'ACTIVE') cls = 'active';
    else if (d.status === 'ERROR') cls = 'error';

    const rows = [];
    if (d.platform != null) rows.push(['Platform', d.platform]);
    if (d.uid) rows.push(['Account UID', d.uid]);
    if (d.name) rows.push(['Account Name', d.name]);
    if (d.region) rows.push(['Region', d.region]);
    if (d.open_id) rows.push(['Open ID', d.open_id]);
    if (d.online_ip) rows.push(['Online IP', d.online_ip]);
    if (d.chat_ip) rows.push(['Chat IP', d.chat_ip]);
    rows.push(['Elapsed', secs.toFixed(2) + 's']);

    const tried = (d.tried || []).map(t => t.platform).filter(x => x != null).join(', ');

    res.innerHTML =
      '<div class="res-head">' +
        '<div class="pill ' + cls + '">' + esc(d.status || 'UNKNOWN') + '</div>' +
        '<div class="res-sub">' + esc((d.token_type || '').toUpperCase()) + '</div>' +
      '</div>' +
      '<p class="reason">' + esc(d.reason || '') + '</p>' +
      '<div class="kv">' + rows.map(r =>
        '<div class="item"><div class="k">' + esc(r[0]) + '</div><div class="v">' + esc(r[1]) + '</div></div>'
      ).join('') + '</div>' +
      (tried ? '<div class="tried">Platforms tried: ' + esc(tried) + '</div>' : '');

    res.classList.add('show');
  }

  function showError(msg) {
    const res = document.getElementById('result');
    res.innerHTML =
      '<div class="res-head"><div class="pill error">ERROR</div></div>' +
      '<p class="reason">' + esc(msg) + '</p>';
    res.classList.add('show');
  }

  async function run() {
    const token = document.getElementById('tokenInput').value.trim();
    const region = document.getElementById('region').value;
    const btn = document.getElementById('runBtn');
    const res = document.getElementById('result');

    if (!token) {
      showError('Token daalo bhai.');
      return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> RUNNING...';
    res.classList.remove('show');

    const t0 = performance.now();
    try {
      const r = await fetch('/api/ban', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: mode, token: token, region: region })
      });
      const data = await r.json();
      render(data, (performance.now() - t0) / 1000);
    } catch (e) {
      showError('Network error: ' + e.message);
    }

    btn.disabled = false;
    btn.textContent = 'RUN BAN';
  }

  document.getElementById('runBtn').addEventListener('click', run);
  document.getElementById('tokenInput').addEventListener('keydown', e => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run();
  });
</script>
</body>
</html>
"""


@app.get("/")
def index():
    return HTML


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)
