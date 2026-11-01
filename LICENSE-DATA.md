# 데이터 라이선스 / Data licence

## 데이터베이스: ODbL 1.0

이 저장소 릴리스의 `camdb.scam`과 `camdb-esp32.scam`(카메라 DB)은 OpenStreetMap 도로에 카메라를 맞추고 OSM에서
접근 경로·구간단속 경로·터널을 만든 파생 데이터베이스다. 파일 전체를 Open Database License 1.0으로 제공한다.

- 라이선스 원문: https://opendatacommons.org/licenses/odbl/1-0/
- 각 파일의 문자열 블록(SCAMMETA)에도 `license=ODbL-1.0`과 출처 고지가 들어 있다.
- ODbL 4.6(a): 파생 데이터베이스 전체를 각 릴리스의 `camdb.scam`·`camdb-esp32.scam`으로 기계가 읽을 수 있는 형태로
  무료 제공한다. 각 릴리스의 `report.md`에 입력 데이터 기준일과 OSM 기준 시각이 적혀 있다. (만드는 코드는 비공개 저장소에
  있다.)
- 파일을 암호화하거나 난독화하지 않는다. `manifest.txt`의 서명은 내용이 바뀌지 않았음을 확인하는 데만 쓴다.

> The databases are made available under the Open Database License (ODbL) 1.0. Any rights in individual contents
> of the database are licensed under the terms stated below.
> Contains information from OpenStreetMap (https://www.openstreetmap.org/copyright), which is made available here
> under the Open Database License (ODbL). Map data (c) OpenStreetMap contributors.

## 내용물의 권리(ODbL 2.4)

| 내용 | 출처 | 조건 |
|---|---|---|
| 도로·터널·접근 경로·구간 경로 | OpenStreetMap 기여자(Geofabrik 대한민국 추출본) | ODbL 1.0 |
| 고정식 카메라 위치·종류·제한속도 | 경찰청·지방자치단체, 공공데이터포털 「전국무인교통단속카메라표준데이터」(15028200) | 공공데이터포털 이용조건(각 릴리스 `LICENSE-DATA.txt`에 그달 데이터셋 페이지의 이용허락범위 문구) |
| 이동식 단속 부스 위치 | 충청북도경찰청(15141314), 제주특별자치도경찰청(15141086), 공공데이터포털 파일데이터 | 이용허락범위 제한 없음(2026-10-31 확인) |
| 기계용 목록(`cameras.tsv.gz`) | 위 공공데이터를 정리한 목록(OSM에 맞추기 전 좌표) | 공공데이터포털 이용조건 |

배포 작업은 매달 데이터셋 페이지의 이용허락범위를 읽어 기록하고, 문구가 변경금지·상업적 이용금지 같은 제한 조건으로
바뀌면 배포하지 않는다.

이 문서는 법률 자문이 아니다.
