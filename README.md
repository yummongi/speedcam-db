# speedcam-db — 과속 단속 카메라 DB

speedcam-alert 앱(태블릿)과 ESP32 표시기가 받는 카메라 DB다. 매달 공공데이터와 OpenStreetMap으로 새로 만들어
자동으로 올린다. 이 저장소의 파일은 자동으로 맞춰지므로 직접 고치지 않는다.

## 릴리스 파일

| 파일 | 내용 |
|---|---|
| `manifest.txt` | 서명한 목록(순번, 기준일, 파일 크기·SHA-256, 카메라 수). 기기는 서명을 먼저 확인한다 |
| `camdb.scam` | 태블릿 앱용 카메라 DB(SCAM v1) |
| `camdb-esp32.scam` | ESP32용. 같은 카메라, 접근 경로만 더 줄임 |
| `cameras.tsv.gz` | 실제 카메라 한 곳에 한 줄(배포 사이 추가·삭제·변경 비교용) |
| `report.md` | 빌드 보고서(단계별 건수, 경고, 이동식 부스, 이용허락범위) |
| `LICENSE-DATA.txt` | 이 릴리스의 데이터 출처와 라이선스 |
| `SHA256SUMS.txt` | 위 파일들의 SHA-256 |
| `notes.md` | 릴리스 설명 |

- 태그는 `db-<빌드 시각 UTC YYYYMMDDHHMM>`이다. 기기는 순번이 더 큰 DB만 받는다.
- `manifest.txt`에 `urgent=1`이 있으면 급한 배포(예전 DB로 되돌리기 등)다. ESP32 표시기도 기준일과 상관없이 받는다.
- 최신 목록: `https://github.com/yummongi/speedcam-db/releases/latest/download/manifest.txt`
- 릴리스는 최근 24개만 남긴다.

## 검증하는 법

이 저장소의 `db-signing-pubkey.txt`는 서명 공개키(ECDSA P-256, DER SubjectPublicKeyInfo의 base64)다. 빈 폴더에서
아래 순서대로 실행한다(리눅스·macOS, openssl 필요).

```sh
curl -LO https://raw.githubusercontent.com/yummongi/speedcam-db/main/db-signing-pubkey.txt
curl -LO https://github.com/yummongi/speedcam-db/releases/latest/download/manifest.txt
base64 -d db-signing-pubkey.txt > pub.der                            # macOS 12 이하는 base64 -D
openssl pkey -pubin -inform DER -in pub.der -out pub.pem
sed '$d' manifest.txt > body.txt                                     # 마지막 sig= 줄을 뺀 본문(파일은 LF로 끝남)
grep '^sig=' manifest.txt | cut -d= -f2- | base64 -d > sig.der
openssl dgst -sha256 -verify pub.pem -signature sig.der body.txt     # Verified OK
# 같은 릴리스의 나머지 파일을 받은 뒤(releases/download/<tag>/<파일>)
sha256sum -c SHA256SUMS.txt                                          # macOS는 shasum -a 256 -c SHA256SUMS.txt
```

공개키도 같은 저장소에서 받으므로, 이 검사는 파일이 이 공개키로 서명된 뒤 바뀌지 않았음을 확인한다(기기는 빌드에 넣은
공개키로 같은 검사를 한다).

## 들어 있지 않은 것

- 이동식(삼각대형) 단속, 순찰차 탑재형, 암행순찰차 단속: 위치를 공개하는 데이터가 없다.
- 이동식 단속 부스는 충청북도·제주특별자치도경찰청이 공개한 설치 장소만 넣었다. 그날 장비가 있는지는 알 수 없다.
- 정확성·최신성을 보장하지 않는다. 실제 도로의 표지와 제한속도를 따른다.

## 출처와 라이선스 (Data sources and licence)

카메라 DB(`camdb.scam`, `camdb-esp32.scam`)는 OpenStreetMap의 파생 데이터베이스이며
[Open Database License(ODbL) 1.0](https://opendatacommons.org/licenses/odbl/1-0/)으로 제공한다. 자세한 내용은
[LICENSE-DATA.md](LICENSE-DATA.md)와 각 릴리스의 `LICENSE-DATA.txt`를 본다.

- 도로·터널·접근 경로: OpenStreetMap — Map data © OpenStreetMap contributors, https://www.openstreetmap.org/copyright
- 카메라 위치·종류·제한속도: 경찰청·지방자치단체, 공공데이터포털 「전국무인교통단속카메라표준데이터」
- 이동식 단속 부스: 충청북도경찰청, 제주특별자치도경찰청(공공데이터포털 파일데이터)

> The camera databases in this repository's releases are made available under the Open Database License (ODbL) 1.0.
> Contains information from OpenStreetMap (https://www.openstreetmap.org/copyright), which is made available here
> under the ODbL. Map data (c) OpenStreetMap contributors. Camera data: Korean National Police Agency (KNPA) and local
> governments via data.go.kr.
