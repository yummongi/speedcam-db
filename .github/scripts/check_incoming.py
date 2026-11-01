"""incoming/<tag> 가지 검사(공개 저장소 release.yml이 실행). 표준 라이브러리 + cryptography만 쓴다.

check: incoming/에 정확히 8개 파일, manifest.txt 형식·서명(main의 db-signing-pubkey.txt)·규칙(seq는 0이 아님, 선택 키
       urgent는 없거나 0·1), 가지 이름 == incoming/<tag>,
       매니페스트에 적힌 파일의 크기·sha256, SCAM 헤더(기준일·카메라 수·CRC)와 메타(built == seq, variant),
       SHA256SUMS.txt(나머지 파일). 통과하면 --github-output 파일에 tag·seq·data_date를 쓴다(정규식으로 확인한 값만).
newer: 우리 seq가 현재 latest 릴리스의 manifest.txt seq보다 크면 true(latest가 없거나 읽지 못하면 true).
prune: 표준 입력의 태그 목록에서 db-<12자리>를 순번 큰 것부터 --keep개 남기고 지울 태그를 출력.
매니페스트를 셸로 읽지(source·eval) 않는다.

종료 코드: 0 통과, 1 검사 실패, 2 사용법 오류.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import os
import re
import struct
import sys
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

MAX_MANIFEST = 8 * 1024
MAX_NOTES = 100 * 1000
FILES = {"phone": "camdb.scam", "esp32": "camdb-esp32.scam", "tsv": "cameras.tsv.gz"}
CAPS = {"phone": 32 * 1024 * 1024, "esp32": 0x6F0000, "tsv": 5 * 1000 * 1000}
RELEASE_FILES = ("manifest.txt", "camdb.scam", "camdb-esp32.scam", "cameras.tsv.gz", "report.md", "LICENSE-DATA.txt",
                 "SHA256SUMS.txt", "notes.md")
SUMMED = tuple(sorted(f for f in RELEASE_FILES if f != "SHA256SUMS.txt"))
KEY = re.compile(r"[a-z0-9_.]{1,32}")
SEQ = re.compile(r"\d{12}")
HEX = re.compile(r"[0-9a-f]{64}")
INT = re.compile(r"\d{1,12}")
TAG = re.compile(r"db-(\d{12})")


class Bad(Exception):
    pass


def parse_manifest(data: bytes) -> tuple[dict, bytes, bytes]:
    if len(data) > MAX_MANIFEST:
        raise Bad("manifest.txt가 8 KiB를 넘음")
    if any(not (b == 0x0A or 0x20 <= b <= 0x7E) for b in data):
        raise Bad("manifest.txt에 ASCII가 아닌 바이트")
    text = data[:-1] if data.endswith(b"\n") else data
    lines = text.split(b"\n") if text else []
    if not lines or not lines[-1].startswith(b"sig="):
        raise Bad("마지막 줄이 sig=가 아님")
    body = data[:len(text) - len(lines[-1])]
    f: dict = {}
    for line in lines:
        k, sep, v = line.partition(b"=")
        key = k.decode("ascii")
        if not sep or not KEY.fullmatch(key):
            raise Bad(f"줄 형식이 틀림: {line[:40]!r}")
        if key in f:
            raise Bad(f"키 중복: {key}")
        f[key] = v.decode("ascii")
    try:
        sig = base64.b64decode(f["sig"], validate=True)
    except ValueError:
        raise Bad("sig가 base64가 아님") from None
    return f, body, sig


def load_pubkey(path: str) -> ec.EllipticCurvePublicKey:
    with open(path, encoding="ascii") as fh:
        b64 = fh.read().strip()
    if not b64:
        raise Bad("db-signing-pubkey.txt가 비어 있음")
    try:
        key = serialization.load_der_public_key(base64.b64decode(b64, validate=True))
    except ValueError:
        raise Bad("db-signing-pubkey.txt를 읽지 못함") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise Bad("공개키가 P-256이 아님")
    return key


def check_rules(f: dict) -> list[str]:
    errs = []
    if f.get("format") != "1":
        errs.append("format ≠ 1")
    if not INT.fullmatch(f.get("min_scam_version", "")) or int(f["min_scam_version"]) > 1:
        errs.append("min_scam_version이 1 이하가 아님")
    seq = f.get("seq", "")
    if not SEQ.fullmatch(seq) or int(seq) == 0:
        errs.append("seq가 0이 아닌 12자리 숫자가 아님")
    if f.get("tag") != "db-" + seq:
        errs.append("tag ≠ db-<seq>")
    if f.get("urgent", "0") not in ("0", "1"):   # 선택 키(없거나 0 = 급하지 않음, 1 = 되돌리기 등 바로 받을 것)
        errs.append("urgent가 0이나 1이 아님")
    dd = f.get("data_date", "")
    try:
        if not re.fullmatch(r"\d{8}", dd):
            raise ValueError
        datetime.datetime.strptime(dd, "%Y%m%d")
    except ValueError:
        errs.append("data_date가 YYYYMMDD가 아님")
    for v, name in FILES.items():
        if f.get(f"{v}.file") != name:
            errs.append(f"{v}.file ≠ {name}")
        size = f.get(f"{v}.size", "")
        if not INT.fullmatch(size) or not 0 < int(size) <= CAPS[v]:
            errs.append(f"{v}.size 범위 밖")
        if not HEX.fullmatch(f.get(f"{v}.sha256", "")):
            errs.append(f"{v}.sha256 형식")
    for k in ("cameras",):
        if not INT.fullmatch(f.get(k, "")):
            errs.append(f"{k} 형식")
    return errs


def scam_errors(f: dict, variant: str, data: bytes) -> list[str]:
    name = FILES[variant]
    errs = []
    if len(data) < 64 or data[:4] != b"SCAM":
        return [f"{name}: SCAM 파일이 아님"]
    version, = struct.unpack_from("<H", data, 4)
    date, cams = struct.unpack_from("<II", data, 8)
    off_strings, crc, size = struct.unpack_from("<III", data, 52)
    if version != 1 or size != len(data) or not 64 <= off_strings <= size:
        return [f"{name}: 헤더가 틀림"]
    if zlib.crc32(data[:56] + b"\0\0\0\0" + data[60:]) & 0xFFFFFFFF != crc:
        errs.append(f"{name}: CRC 불일치")
    if str(date) != f.get("data_date"):
        errs.append(f"{name}: 기준일 {date} ≠ {f.get('data_date')}")
    if str(cams) != f.get("cameras"):
        errs.append(f"{name}: 카메라 수 {cams} ≠ {f.get('cameras')}")
    meta = parse_meta(data[off_strings:size])
    if meta.get("built") != f.get("seq") or meta.get("variant") != variant:
        errs.append(f"{name}: 메타(built·variant)가 매니페스트와 다름")
    return errs


def parse_meta(block: bytes) -> dict:
    if not block or len(block) > 512 or not block.startswith(b"SCAMMETA 1\n") or not block.endswith(b"\n"):
        return {}
    out: dict = {}
    for line in block[len(b"SCAMMETA 1\n"):-1].split(b"\n"):
        k, sep, v = line.partition(b"=")
        if not sep or any(not 0x20 <= c <= 0x7E for c in v):
            return {}
        try:
            key = k.decode("ascii")
        except UnicodeDecodeError:
            return {}
        if not KEY.fullmatch(key) or key in out:
            return {}
        out[key] = v.decode("ascii")
    b = out.get("built", "")
    return out if SEQ.fullmatch(b) and int(b) != 0 else {}   # built 000000000000은 메타 없음(기기와 같음)


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(d: str, pub, branch: str) -> dict:
    names = sorted(os.listdir(d))
    if tuple(names) != tuple(sorted(RELEASE_FILES)):
        raise Bad(f"incoming/ 파일 목록이 다름: {', '.join(names)[:200]}")
    for n in names:
        p = os.path.join(d, n)
        if os.path.islink(p) or not os.path.isfile(p):
            raise Bad(f"{n}: 일반 파일이 아님")
    with open(os.path.join(d, "manifest.txt"), "rb") as fh:
        data = fh.read(MAX_MANIFEST + 1)
    f, body, sig = parse_manifest(data)
    try:
        pub.verify(sig, body, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Bad("manifest.txt 서명 검증 실패") from None
    errs = check_rules(f)
    if errs:
        raise Bad("규칙 위반: " + "; ".join(errs))
    if branch != "incoming/" + f["tag"]:
        raise Bad(f"가지 이름 {branch!r} ≠ incoming/{f['tag']}")
    for v, name in FILES.items():
        p = os.path.join(d, name)
        if os.path.getsize(p) != int(f[f"{v}.size"]):
            errs.append(f"{name}: 크기가 매니페스트와 다름")
            continue
        if sha256(p) != f[f"{v}.sha256"]:
            errs.append(f"{name}: sha256가 매니페스트와 다름")
            continue
        if v != "tsv":
            with open(p, "rb") as fh:
                errs += scam_errors(f, v, fh.read())
    with open(os.path.join(d, "SHA256SUMS.txt"), encoding="ascii") as fh:
        sums = {}
        for line in fh.read().splitlines():
            m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
            if not m or m.group(2) in sums:
                raise Bad("SHA256SUMS.txt 형식")
            sums[m.group(2)] = m.group(1)
    if tuple(sorted(sums)) != SUMMED:
        errs.append("SHA256SUMS.txt 파일 목록이 다름")
    else:
        errs += [f"{n}: SHA256SUMS.txt와 다름" for n, h in sums.items() if sha256(os.path.join(d, n)) != h]
    if os.path.getsize(os.path.join(d, "notes.md")) > MAX_NOTES:
        errs.append("notes.md가 너무 큼")
    if errs:
        raise Bad("; ".join(errs))
    return f


def manifest_seq(path: str) -> int:
    """latest 릴리스 manifest.txt의 seq(읽지 못하면 0). 서명은 보지 않는다(비교용)."""
    try:
        with open(path, "rb") as fh:
            f, _, _ = parse_manifest(fh.read(MAX_MANIFEST + 1))
    except (OSError, Bad, UnicodeDecodeError):
        return 0
    s = f.get("seq", "")
    return int(s) if SEQ.fullmatch(s) else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="incoming/<tag> 가지 검사")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check")
    p.add_argument("--dir", required=True)
    p.add_argument("--pubkey-file", required=True)
    p.add_argument("--branch", required=True)
    p.add_argument("--github-output")
    p = sub.add_parser("newer")
    p.add_argument("--seq", required=True)
    p.add_argument("--manifest", help="현재 latest 릴리스의 manifest.txt(없으면 latest 없음)")
    p = sub.add_parser("prune")
    p.add_argument("--keep", type=int, default=24)
    a = ap.parse_args(argv)
    if a.cmd == "check":
        try:
            f = check(a.dir, load_pubkey(a.pubkey_file), a.branch)
        except (Bad, OSError, UnicodeDecodeError) as e:
            print(f"검사 실패: {e}", file=sys.stderr)
            return 1
        out = {"tag": f["tag"], "seq": f["seq"], "data_date": f["data_date"]}
        if not (TAG.fullmatch(out["tag"]) and SEQ.fullmatch(out["seq"]) and re.fullmatch(r"\d{8}", out["data_date"])):
            print("검사 실패: 출력 값 형식", file=sys.stderr)
            return 1
        if a.github_output:
            with open(a.github_output, "a", encoding="ascii") as fh:
                fh.writelines(f"{k}={v}\n" for k, v in out.items())
        print(f"검사 통과: {out['tag']}(기준일 {out['data_date']})")
        return 0
    if a.cmd == "newer":
        if not SEQ.fullmatch(a.seq) or int(a.seq) == 0:
            print("seq 형식", file=sys.stderr)
            return 2
        latest = manifest_seq(a.manifest) if a.manifest else 0
        print("true" if int(a.seq) > latest else "false")
        return 0
    tags = [t.strip() for t in sys.stdin.read().split()]
    db = sorted({t for t in tags if TAG.fullmatch(t)}, key=lambda t: int(t[3:]), reverse=True)
    for t in db[max(a.keep, 1):]:
        print(t)
    return 0


if __name__ == "__main__":
    sys.exit(main())
