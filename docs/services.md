# 리눅스 서비스 운영

Pyraspis는 리눅스에서 systemd 서비스 몇 개로 동작합니다. 모든 서비스는 설정 파일
`/etc/hyeongi/hyeongi.yaml` 하나를 공유합니다.

| 서비스 | 하는 일 | 설치 스크립트 |
|---|---|---|
| `hyeongid` | 데몬. IDS 경보 연동, 머신러닝 탐지(모델이 있을 때), 차단 만료, 한 시간 간격의 LLM 검토 | `install-services.sh` |
| `hyeongi-capture` | 머신러닝 학습용 정상 트래픽 수집 (패킷 헤더만, `/var/lib/hyeongi/benign-<시작 시각>.pcapNN`, 기본 최대 4 GB. 그 절반은 지금 실행분, 나머지 절반은 이전 실행분. 설정 `capture.headers_keep_days`를 주면 그 날수보다 오래된 파일을 `hyeongid`가 지움) | `install-capture.sh` |
| `hyeongi-ids` | Pyraspis가 관리하는 Snort 3 센서 (JSON 경보, 포트 스캔 탐지) | `install-snort.sh` |
| `suricata` | Pyraspis가 설치하지 않는 배포판의 Suricata. `use-suricata.sh`로 경보 파일을 연결한 기기에서는 `hyeongi-ids` 대신 이 서비스가 앱과 `hyeongi services`·`hyeongi stats`에 표시됩니다. `hyeongi stop`과 실습 모드는 이 서비스를 멈추지 않습니다 | 배포판 패키지 |
| `hyeongi-xdp` | XDP 프로그램 부착 (`backend: xdp`일 때만) | `install-xdp.sh` |

## 설치

```bash
sudo bash packaging/install-capture.sh  <인터페이스>
sudo bash packaging/install-services.sh --iface <인터페이스>
sudo bash packaging/install-snort.sh    --iface <인터페이스>      # --community: 커뮤니티 규칙 포함
hyeongi services
```

`install-services.sh`는 설정 파일이 없을 때만 만들기 때문에, 다시 실행해도 기존 설정을
덮어쓰지 않습니다. 같은 스크립트가 `hyeongi`와 `hyeongid` 명령을 `/usr/local/bin`에
연결합니다.

## 안전 모델

- 설정 파일은 `enforce: false`로 시작합니다. 이 상태에서 탐지기는 `[would-block] <IP>`를
  기록만 하고 아무것도 차단하지 않습니다. `hyeongi logs`로 한동안 지켜본 뒤 차단을 켭니다.
- 사설망(RFC1918), 루프백, 링크 로컬, 멀티캐스트 주소는 `block_private: true`가 아니면
  차단하지 않습니다. 게이트웨이처럼 반드시 통신해야 하는 주소는 `skip:`에 등록합니다.
- 이 컴퓨터가 지금 쓰는 DNS 서버, 기본 게이트웨이, 자기 주소는 차단하지 않습니다
  (`protect_local: true`). 1분마다 다시 읽으므로 노트북이 다른 네트워크로 옮겨도 따라갑니다.
- Snort의 프로토콜 이상 검사기(gid 116 디코더, 119 http_inspect, 128 ssh, 129 stream_tcp,
  137 ssl) 경보와, 이 컴퓨터가 보낸 트래픽에 대한 ICMP 응답 규칙(1:402, 1:408)으로는 차단하지
  않습니다(`ids.ignore_gids`, `ids.ignore_rules`). 평범한 HTTPS 트래픽에서도 흔히 나는 경보라,
  그대로 두면 일반 웹 서버 수백 곳이 공격자로 찍힙니다. 이 경보들도 검토 보고서에는 보입니다.
- Suricata가 스스로 내는 알림(패킷 해석·연결 상태·프로토콜 해석 규칙, sid 2200000~2299999,
  내용이 `SURICATA`로 시작)으로는 차단하지 않습니다(`ids.ignore_ranges`). Snort의 gid 116·119·129와
  같은 종류로, 늦게 온 패킷이나 서버의 특이한 응답에서 납니다. ET Open의 정보성 규칙 묶음
  (`ET INFO`, `ET HUNTING`)은 혼자서는 차단하지 않고 검토 보고서에만 올립니다(`ids.review_prefixes`).
- 모든 차단은 `block_timeout`(기본 1시간)이 지나면 해제됩니다.
- LLM 검토는 읽기 전용입니다. 경보와 차단 목록을 읽고 오탐 의심 IP와 `skip:` 제안을 보고서에
  쓸 뿐, 차단 목록이나 설정을 직접 바꾸지 않습니다. 경보 내용으로 LLM을 속여 차단을 풀게
  만드는 공격을 막기 위해서입니다.

차단을 켜는 방법은 다음과 같습니다.

```bash
sudo sed -i 's/^enforce: false/enforce: true/' /etc/hyeongi/hyeongi.yaml
sudo systemctl restart hyeongid
```

## 공격 실습 중 학습 데이터 수집 멈추기

수집 서비스와 flow 기록은 지금 흐르는 트래픽을 정상 트래픽으로 저장합니다. 같은 컴퓨터나 같은
네트워크에서 공격 실습을 하면 그 트래픽까지 정상으로 저장되므로, 실습 전에 멈춥니다.

```bash
sudo hyeongi pause 칼리 실습      # 탐지는 계속, 학습 데이터 저장만 멈춤
sudo hyeongi resume
```

멈춘 동안에는 재부팅해도 `hyeongi-capture`가 다시 시작되지 않습니다(3.0.0rc43부터. 그 전에
설치했다면 `install-capture.sh`를 다시 실행해야 적용됩니다).

멈춘 시각과 다시 시작한 시각은 `/var/lib/hyeongi/pauses.log`에 남습니다. 실습 트래픽이
가상 머신의 내부 네트워크 안에서만 오간다면 노트북의 랜카드를 지나지 않으므로 멈추지 않아도
됩니다.

## 시그니처 탐지기

`hyeongid`는 설정 파일의 `ids:` 항목에 적힌 경보 파일을 읽습니다. Snort 3의 `alert_json`과
Suricata의 `eve.json`을 모두 읽으며, 줄마다 형식을 자동으로 구분합니다.

`install-snort.sh`는 Pyraspis가 Snort 3를 직접 실행하도록 설정합니다.

- `snort`와 기본 `snort.lua`를 찾습니다(`--base 경로`로 지정 가능). 기본 `snort.lua`는
  수정하지 않습니다.
- `/etc/hyeongi/snort/hyeongi.lua`를 만듭니다. 이 파일은 기본 설정을 불러온 뒤 JSON 경보,
  `port_scan` 검사기와 내장 규칙, Pyraspis의 `local.rules`(`--community`를 주면 Snort 3
  커뮤니티 규칙까지)를 더합니다.
- `snort -T`로 검증한 뒤에만 서비스를 켭니다. 사용 중인 Snort가 `port_scan` 설정을 거부하면
  그 부분을 빼고 다시 검증합니다.
- 설정 파일의 경보 파일 경로를 `/var/log/hyeongi/snort/alert_json.txt`로 바꿉니다. 기존
  설정은 `hyeongi.yaml.bak`으로 남습니다.

규칙 파일은 `/etc/hyeongi/snort/local.rules`입니다. 고친 뒤에는
`sudo systemctl restart hyeongi-ids`를 실행합니다. 파일 끝에는 전체 경로를 시험하는 ICMP
규칙이 주석으로 들어 있습니다. 경보 파일은 100 MB마다 교체되며, 데몬은 새 파일을 자동으로
따라갑니다.

Snort를 직접 실행하려면 `install-snort.sh`를 건너뛰고 `ids.alert_file`에 Snort가 쓰는
`alert_json.txt` 경로를 적습니다. 배포판의 Suricata를 쓰려면 `docs/linux.md`를 참고합니다.

## 머신러닝 모델

`hyeongid`는 `ml.model` 파일이 있을 때만 머신러닝 탐지를 켭니다.

```bash
mergecap -w ~/hyeongi-data/benign_train.pcap /var/lib/hyeongi/benign*.pcap*
# 학습 데이터 생성, 학습, 평가는 README의 "머신러닝 모델 학습" 참고
sudo cp ~/hyeongi-data/hyeongi.joblib /var/lib/hyeongi/model.joblib
sudo sed -i 's/^  threshold: .*/  threshold: 0.95/' /etc/hyeongi/hyeongi.yaml   # hyeongi eval이 알려 준 값
sudo systemctl restart hyeongid
```

## XDP 집행

기본 집행 방식은 nftables set입니다. `install-xdp.sh`를 실행하면 XDP로 바뀝니다. XDP는
커널이 패킷 구조체(skb)를 만들기 전에 차단 대상 패킷을 버립니다. 성능 측정에서 차단 시
패킷당 CPU 사용량은 다른 해시 기반 방식의 절반 정도였습니다(`docs/results.md`).

```bash
sudo dnf install -y clang bpftool libbpf-devel          # 배포판별 패키지는 docs/linux.md
sudo bash packaging/install-xdp.sh --iface <인터페이스>   # 드라이버가 지원하면 --mode native
sudo hyeongi xdp                                      # 차단 IP 수, 버린 패킷 수
sudo bash packaging/install-xdp.sh --revert             # nftables로 되돌리기
```

동작 방식은 다음과 같습니다.

- `hyeongi/bpf/hyeongi_xdp.c`를 clang으로 컴파일하고 `bpftool prog load ... pinmaps`로
  읽어 들입니다. 맵은 `/sys/fs/bpf/hyeongi`에 고정되고, 프로그램은 `bpftool net attach`로
  인터페이스에 붙습니다. 이 부착은 Pyraspis 프로세스와 관계없이 커널에 남으며, 부팅 시
  `hyeongi-xdp`가 다시 붙입니다.
- 인터페이스가 없어졌다가 다시 생기면 맵은 남고 부착만 사라집니다. `hyeongid`가 1분마다
  확인해 다시 붙이며(3.0.0rc43부터), 붙이지 못한 동안에는 차단을 `[BLOCK]`으로 기록하지
  않고 `[would-block]`과 이유를 남깁니다. `sudo hyeongi xdp`의 `loaded for` 줄에서 지금
  상태를 볼 수 있습니다.
- 탐지기는 고정된 해시 맵에 항목을 넣습니다. IPv4는 `hyeongi_block`(키: 출발지 IPv4 4바이트),
  IPv6는 `hyeongi_block6`(키: 출발지 IPv6 16바이트)이고, 값은 둘 다 `CLOCK_MONOTONIC` 기준
  만료 시각입니다. XDP 프로그램이 만료 시각을 직접 확인하고 지난 항목을 지우므로 `block_timeout`이
  nftables와 똑같이 동작합니다.
- 무선 랜카드는 보통 native XDP를 지원하지 않습니다. `mode: generic`은 모든 랜카드에서
  동작합니다.
- IPv4와 IPv6를 모두 다룹니다(3.0.0rc33부터). IPv6는 주소 하나(/128) 단위로 막으므로, /64 안에서
  주소를 계속 바꾸는 공격자는 항목 하나로 막히지 않습니다. rc33 이전에 붙인 프로그램에는 IPv6 맵이
  없으니 `sudo systemctl restart hyeongi-xdp`로 다시 붙여야 합니다. 재부팅하면 차단 항목은
  사라집니다(nftables도 같습니다).

`enforce:`는 집행 방식과 별개입니다. `enforce: false`이면 어느 쪽 차단 목록에도 아무것도
쓰지 않습니다.

## 수집 품질 보고 (`hyeongi quality`)

흐름 기록은 학습 자료의 정상 쪽 절반입니다. 공격은 이 컴퓨터로 **들어오는** 접속이므로, 정상 쪽에도
들어오는 접속이 충분하고 다양해야 합니다. `sudo hyeongi quality`는 하루 단위로 기록에 무엇이 들어
있는지 셉니다. 주소는 출력하지 않고 개수와 포트 번호만 냅니다.

| 항목 | 뜻 |
|---|---|
| in-starts | 이 컴퓨터로 들어온 접속 중 기록에서 시작된 것 (학습에 쓰는 것) |
| gen / ssh / other | 트래픽 생성기의 포트로 온 것 / SSH로 온 것(만든 것과 진짜를 구별할 수 없음) / 그 밖 |
| sources, kinds | 몇 곳에서 왔는지, 프로토콜·포트 조합이 몇 가지인지 |
| hours | 들어온 접속이 한 건이라도 있었던 시간 수 (24 중) |
| gap | 줄이 하나도 없던 가장 긴 구간(분). 수집이나 네트워크가 멈춘 시간 |
| practice, recording | 실습 모드 구간이나 공격 녹화 구간 안의 줄 수. 0이어야 깨끗함 |
| thin | 기준(`quality.THIN`, 설정 `quality.thin`)에 못 미친 항목 |

생성기가 쓰는 포트는 설정 `quality.generator_ports`에 적습니다(`tcp/8080` 형식). 매일 밤 저장하려면
타이머로 `python3 -m hyeongi.quality --write --yesterday`를 돌립니다. 결과는
`/var/lib/hyeongi/quality/날짜.json`에 남고, 끝난 날은 그 파일에서 다시 읽습니다.

## LLM 검토와 Ollama

LLM 검토는 한 시간마다 돌지만, 판단할 주소가 하나도 없으면 모델을 부르지 않고 보고서만 씁니다.
모델을 부른 때와 그 결과는 `journalctl -u hyeongid`에 `triage [*] llm: ...` 줄로 남습니다.

Ollama를 늘 켜 두지 않는 컴퓨터에서는 검토가 모델을 부를 때만 켜고 끝나면 끄게 할 수 있습니다.

```yaml
triage:
  start_cmd: systemctl --user -M USER@ start ollama-hold@hyeongi.service
  stop_cmd: systemctl --user -M USER@ stop ollama-hold@hyeongi.service
  start_wait: 45
```

- `start_cmd`는 모델을 부르기 직전에, `stop_cmd`는 검토가 끝난 뒤(실패해도) 실행됩니다. 셸을 거치지
  않으므로 `|`, `&&`, 따옴표 안의 변수는 쓸 수 없습니다.
- 두 명령은 Ollama가 이미 켜져 있어도 **항상** 실행됩니다. 다른 프로그램이 켜 둔 Ollama는 그
  프로그램이 검토 도중에 끌 수 있기 때문입니다. 그래서 Ollama 서비스 자체를 켜고 끄는 명령을 넣으면
  안 됩니다. 같은 Ollama를 쓰는 다른 프로그램의 작업을 끊게 됩니다.
- 넣을 것은 "Pyraspis가 쓰는 중"이라는 표시 유닛입니다. Ollama 서비스에 `StopWhenUnneeded=yes`를 주고,
  쓰는 프로그램마다 `Requires=`와 `After=`로 그 서비스를 요구하는 유닛(위 예의
  `ollama-hold@이름.service`)을 켜고 끄면, 표시가 하나도 남지 않았을 때만 systemd가 Ollama를 끕니다.
- `hyeongid`는 관리자 권한으로 돌고 Ollama는 보통 사용자 서비스이므로, 명령에 `--user -M 사용자@`를
  붙입니다. 그 사용자가 로그인해 있지 않으면 시작 명령이 실패하고, 그 검토는 "LLM 실패"로 남습니다.
- 설정한 뒤에는 `sudo hyeongi ctl triage check`로 시작, 응답, 모델 유무, 종료를 한 번에 확인합니다.
  모델에게 묻지는 않습니다.

## firewalld, ufw와의 관계

Pyraspis는 firewalld나 ufw의 규칙을 건드리지 않습니다. 모든 규칙은 별도의 nftables 테이블
`ip hyeongi`(IPv4)과 `ip6 hyeongi`(IPv6)에 있으며, 두 테이블의 입력 체인은 우선순위 -150에
붙어 일반 필터 규칙(우선순위 0)보다 먼저 실행됩니다.

- nftables는 하나의 훅에 붙은 모든 체인을 평가합니다. 어느 체인이든 drop은 최종 결정이며,
  다른 테이블의 accept가 이를 뒤집지 못합니다. 따라서 차단된 IP는 firewalld 설정과 관계없이
  차단됩니다.
- Pyraspis는 차단만 하고 허용 규칙은 만들지 않으므로 기존 방화벽 정책을 약하게 만들지
  않습니다.

직접 확인하는 방법입니다(테이블 이름은 firewalld 버전에 따라 다릅니다).

```bash
sudo nft list tables                     # ip hyeongi, ip6 hyeongi, firewalld의 테이블이 보여야 합니다
sudo firewall-cmd --reload
sudo nft list tables                     # 다시 불러온 뒤에도 두 hyeongi 테이블이 남아 있어야 합니다
sudo nft list chain ip hyeongi input   # priority -150 ... ip saddr @blocklist drop
sudo nft list chain ip6 hyeongi input  # priority -150 ... ip6 saddr @blocklist drop
```

firewalld를 다시 불러올 때 `hyeongi` 테이블이 사라지는 환경이라면
`sudo systemctl restart hyeongid`로 다시 만들 수 있습니다. 이 경우 그때까지의 차단 항목은
사라집니다.

## 제거

```bash
sudo bash packaging/install-snort.sh    --uninstall   # /etc/hyeongi/snort는 남김
sudo bash packaging/install-xdp.sh      --revert
sudo bash packaging/install-services.sh --uninstall   # /etc/hyeongi는 남김
sudo bash packaging/install-capture.sh  --uninstall   # 수집한 파일은 남김
sudo hyeongi teardown                               # nftables 테이블 삭제
```
