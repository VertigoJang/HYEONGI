# 출시 전 시험 (가상 머신 포함)

3.0.0을 내기 전에 아래 환경에서 설치와 기능을 확인합니다. 성능 측정(`benchmark/`)은 가상
머신에서 하면 숫자가 의미 없으므로, 여기서는 기능이 동작하는지만 봅니다.

| 환경 | 형태 | 시그니처 탐지기 | 집행 |
|---|---|---|---|
| RHEL 10.3 | 실제 컴퓨터 (확인 완료) | Snort 3 | XDP |
| Windows 11 | 실제 컴퓨터 | Suricata | Windows Defender 방화벽 |
| Windows 10 | VirtualBox | Suricata | Windows Defender 방화벽 |
| Debian 13 | 실제 컴퓨터 (확인 완료) | Suricata 7.0 | XDP(generic) |
| Arch 계열 (Omarchy) | 실제 컴퓨터 (확인 완료) | Suricata 8.0(AUR) | XDP(generic) |
| openSUSE | VirtualBox | Suricata | nftables, XDP(generic) |

"확인 완료"의 범위는 다음과 같습니다.

- RHEL 10.3: 노트북에서 Snort 3와 XDP로 사용했습니다.
- Debian 13: 미니 PC(USB 무선 랜카드)에서 2026년 12월 8일부터 수집용으로 가동하고 있습니다.
  2026년 12월 10일 자체 시험 결과는 통과 20, 경고 1(Ollama 없음), 실패 0입니다.
- Arch 계열: 노트북(Omarchy, 내장 무선 랜카드)에서 가동하고 있습니다. 2026년 12월 10일 자체
  시험 결과는 통과 22, 경고 0, 실패 0입니다.

Debian 13과 Arch 계열에서는 `enforce: false`로만 돌렸습니다. 차단 목록에 넣고 지우는 과정은
자체 시험으로 확인했지만, 탐지기가 정한 차단을 실제로 집행하며 오래 돌린 적은 없습니다. 두
환경 모두 nftables 집행과 native XDP는 시험하지 않았습니다.

## VirtualBox 설정

- **네트워크 어댑터 1: NAT.** 인터넷에 나가는 데 쓰고, 정상 트래픽 수집과 경보 시험도 이
  어댑터로 합니다. 인터페이스 이름은 보통 `enp0s3`이며, 설치 스크립트가 기본 경로를 보고
  자동으로 찾습니다.
- **공격 실습을 할 때만 어댑터 2: 내부 네트워크.** 칼리 같은 공격용 가상 머신과 같은 이름의
  내부 네트워크에 붙입니다. 이 네트워크는 집 네트워크와 분리되어 있습니다.
- **브리지 어댑터는 쓰지 않습니다.** 가상 머신이 집 네트워크에 그대로 올라가므로, 공격
  실습 트래픽이 집 네트워크로 나갈 수 있습니다.
- XDP는 `--mode generic`으로 시험합니다. 가상 랜카드의 native XDP 지원 여부는 확인하지
  않았습니다.
- 메모리는 4 GB 이상을 권합니다. LLM을 가상 머신 안에서 돌리려면 그보다 훨씬 많이 필요합니다.

## 가상 머신 없이 공격 실습: 네트워크 네임스페이스

공격용 가상 머신이 없어도 같은 컴퓨터 안에 격리된 공격자를 만들 수 있습니다.

```bash
sudo bash packaging/lab-netns.sh up          # hyatk(10.199.0.2) ⇄ hy-host(10.199.0.1)
sudo hyeongi demo on hy-host --model 모델파일
sudo ip netns exec hyatk nmap -n -sS -p 1-1000 10.199.0.1
sudo ip netns exec hyatk timeout 10 hping3 -S -p 80 -i u1000 10.199.0.1
sudo hyeongi demo off
sudo bash packaging/lab-netns.sh mode drop   # 피해자 응답 방식 전환 (rst|drop|reject)
sudo bash packaging/lab-netns.sh down
```

- 공격자 네임스페이스에는 기본 경로가 없어 10.199.0.1 말고는 아무 데도 닿지 않습니다.
- 네임스페이스 안에는 DNS가 없어서 nmap은 반드시 `-n`을 붙입니다. 빼면 이름 조회 단계에서 멈추거나 비정상 종료합니다.
- veth는 native XDP를 지원하므로 같은 링크에서 generic과 native를 비교할 수 있습니다.

## LLM(Ollama)

가상 머신마다 Ollama를 설치하지 않아도 시험은 됩니다. Ollama에 연결하지 못하면 자체 시험은
경고(`WARN`)만 내고, 검토 보고서에는 LLM 부분만 비고 "이 컴퓨터의 네트워크 장비와 겹치는
IP" 부분은 그대로 나옵니다.

LLM 부분까지 시험하려면 한 대(예: Windows 11 실제 컴퓨터)에서만 Ollama를 켜고 확인합니다.
다른 컴퓨터의 Ollama를 가상 머신에서 쓰려면 Ollama가 외부 연결을 받도록 바꿔야 하는데, 그러면
같은 네트워크의 다른 기기도 접속할 수 있게 되므로 시험이 끝나면 되돌립니다.

## 순서 (리눅스 가상 머신)

배포판별 패키지 이름은 `docs/linux.md`에 있습니다.

```bash
git clone https://github.com/VertigoJang/HYEONGI ~/hyeongi && cd ~/hyeongi
sudo bash packaging/install-capture.sh
sudo bash packaging/install-services.sh
# 시그니처 탐지기: 배포판의 Suricata를 설치하고 suricata.yaml의 interface를 맞춘 뒤
# (Arch는 AUR에서 설치합니다. docs/linux.md 참고)
sudo suricata-update                      # 기본 규칙(ET Open) 받기
sudo systemctl enable --now suricata
sudo bash packaging/use-suricata.sh
# XDP까지 시험할 때
sudo bash packaging/install-xdp.sh --mode generic
sudo bash packaging/selftest.sh
```

## 순서 (윈도우)

`docs/windows.md`의 준비 단계(Python, Npcap, Suricata)를 마친 뒤 관리자 PowerShell에서
실행합니다.

```powershell
git clone https://github.com/VertigoJang/HYEONGI C:\hyeongi; cd C:\hyeongi
powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1
powershell -ExecutionPolicy Bypass -File packaging\windows\selftest.ps1
```

Windows 10은 2025년 10월 14일에 마이크로소프트의 일반 지원이 끝났습니다. 시험은 하지만,
문서에는 보안 업데이트를 받는 환경에서 쓰라고 적습니다.

## 자동 테스트

`tests/` 폴더의 테스트는 관리자 권한, 네트워크, bpftool 없이 돕니다. 바깥 명령(bpftool,
systemctl 등)을 모두 가짜로 바꿔 놓고, 코드가 그 답을 받았을 때 무엇을 하는지만 봅니다.
pytest가 필요합니다(Debian 계열 패키지 이름: `python3-pytest`).

```bash
python3 -m pytest -q tests
```

| 파일 | 보는 것 |
|---|---|
| `test_xdp_attach.py` | XDP 프로그램이 인터페이스에 붙어 있을 때만 차단을 기록하는지, 떨어졌으면 다시 붙이는지 |
| `test_block_retry.py` | 실패한 차단을 60초 뒤에 다시 시도하는지 |
| `test_net_status.py` | `hyeongi net`이 `enforce` 값과 감시 인터페이스를 사실대로 보여 주는지 |
| `test_practice_demo.py` | `practice end`가 수집 서비스를 되살리는지, 실습 전부터 있던 일시정지는 풀지 않는지, 실습 모드 중 `demo on`을 거부하는지, 진행 중인 실습 녹화를 먼저 끝내는지 |
| `test_practice_record.py` | 실습 녹화가 실습 모드에서만 되는지, Pyraspis가 보는 인터페이스를 거부하는지, 누가 누구를 공격했는지 적은 기록을 남기는지 |
| `test_start_report.py` | `hyeongi start`가 실제로 시작된 서비스만 알리는지 |
| `test_installers.py` | 실습 모드 중에 설치 스크립트가 서비스를 켜거나 부팅 시 시작을 되살리지 않는지 |
| `test_pkg_hints.py` | 없는 명령을 알릴 때 그 배포판에 실제로 있는 설치 명령을 안내하는지 (Arch의 Suricata는 AUR) |
| `test_flow_parts.py` | 긴 연결의 뒤쪽 조각을 접속을 건 쪽의 것으로 기록하는지, 서버의 응답을 밖에서 건 접속으로 읽지 않는지, 탐지기가 접속이 시작되는 조각만 판정하고 이 컴퓨터가 건 접속은 판정하지 않는지, SYN 없이 보내는 탐색(FIN, NULL, Xmas)을 판정하는지 |
| `test_flowlog.py` | 흐름 기록에 `part` 열이 들어가는지, 작은 파일이 많다는 이유로 지워지지 않는지 |
| `test_make_dataset.py` | 예전 기록의 `part`와 `dir`을 접속을 건 쪽 기준으로 다시 계산하는지, 방향이 적히지 않은 입력에서 이 컴퓨터의 주소를 바르게 찾는지, `--max-per-source`가 입력마다 정한 수까지만 남기고 같은 명령에서 같은 행을 고르는지, 녹화(PCAP)를 실시간 탐지기와 같은 시간 기준으로 자르는지 (pandas가 없으면 건너뜀) |
| `test_ml_records.py` | 학습과 평가가 기록을 남기는지, 학습에 쓴 파일로 평가하면 알리는지, 탐지기가 조치하는 행만 세는지, 같은 행이 반복된 데이터에서 서로 다른 행 수를 알리는지 (pandas, scikit-learn, joblib이 없으면 건너뜀) |
| `test_ids_defaults.py` | 이 컴퓨터가 물어본 STUN 서버의 응답 경보(Suricata 1:2016150)로 차단하지 않는지 |
| `test_practice_scrub.py` | 실습 중에 `practice scrub`이 고쳐 쓴 흐름 기록을 실습 중에 쓰인 기록으로 잘못 보지 않는지, 그 뒤에 쓰인 것은 잡아내는지 |
| `test_practice_units.py` | 실습 모드와 `hyeongi start`·`stop`이 이 컴퓨터에 설치된 서비스만 다루고, 없는 서비스는 "설치되지 않음"으로 알리는지 |
| `test_practice_status.py` | `practice status --exit-code`가 실습 모드가 아니면 0, 실습 모드면 3, 상태 파일을 읽지 못하면 2를 돌려주는지, 옵션이 없으면 예전처럼 0인지 |
| `test_not_judged.py` | 학습 데이터에 탐지기가 판정하지 않는 행(이 컴퓨터가 건 접속, 연결의 뒤쪽 조각)이나 방향을 모르는 행이 섞여 있으면 학습이 경고하고 그 수를 기록에 남기는지 (pandas, scikit-learn, joblib이 없으면 건너뜀) |
| `test_exclude_windows.py` | `--exclude-windows`가 적어 준 시각 구간에 걸친 행을 빼고 구간마다 뺀 수를 알리는지, 맞는 행이 없는 구간을 표시하는지, 읽지 못하는 줄을 파일과 줄 번호로 알리고 아무것도 쓰지 않는지 (pandas가 없으면 건너뜀) |
| `test_practice_alerts.py` | 실습 모드 구간(끝난 실습은 기록 파일의 시작·종료 줄, 진행 중인 실습은 지금까지)의 경보를 LLM 검토가 빼고 뺀 수를 보고서에 적는지, 구간이 없으면 예전과 같은지, 시각을 읽지 못하는 경보는 남기는지, 끝이 없는 옛 시작 줄을 구간으로 치지 않는지 |
| `test_ids_service_row.py` | Suricata를 쓰는 기기에서 앱·`hyeongi stats`·`hyeongi services`·`hyeongi start`가 "hyeongi-ids 설치 안 됨" 대신 suricata와 그 상태를 보여 주는지, Snort를 쓰는 기기는 예전과 같은지, 둘 다 아니면 여전히 설치 안 됨으로 알리는지 |
| `test_suricata_events.py` | Suricata가 스스로 내는 알림(sid 2200000~2299999)으로 차단하지 않는지, ET INFO·ET HUNTING 규칙은 검토만 하는지, 공격 규칙(ET SCAN, ET DOS, Pyraspis 규칙)은 그대로 차단으로 이어지는지, 범위와 접두어를 설정으로 비울 수 있는지 |
| `test_gui_selection.py` | 앱의 표가 갱신되어 행이 밀려도 선택이 고른 IP에 남는지(차단 해제가 다른 IP에 적용되지 않는지), 그 IP가 사라지면 선택이 풀리는지, 닫은 상세 창이 갱신 때 다시 열리지 않는지, 디자인을 바꿔도 로직이 쓰는 이름과 "전체 중단" 글자, danger 표시가 남아 있는지. 창을 여는 6개는 PySide6가 없으면 건너뜀 |
| `test_triage_engine.py` | LLM 검토가 모델을 부를 때만 `triage.start_cmd`로 Ollama를 켜고 끝나면(실패해도) `stop_cmd`로 끄는지, 판단할 주소가 없으면 아무것도 켜지 않는지, 시작이 실패하거나 응답이 없으면 오류로 남기는지, 명령이 셸 없이 실행되는지, `--engine-check`가 모델에게 묻지 않는지 |
| `test_quality.py` | `hyeongi quality`가 하루치 흐름 기록에서 들어온 접속의 시작을 포트별로 세는지(생성기 포트, SSH, 그 밖), 그날의 줄만 세는지, 들어온 접속이 있었던 시간 수와 가장 긴 공백을 맞게 내는지, 실습 구간과 공격 녹화 구간 안의 줄을 세는지, 부족한 항목을 짚는지, 출력과 저장 파일에 주소가 없는지 |
| `test_detector_destinations.py` | 탐지기가 멀티캐스트·브로드캐스트로 가는 흐름은 판정하지 않고 기록에는 남기는지, 이 컴퓨터로 온 접속은 그대로 판정하는지 |
| `conftest.py` | 가짜 bpftool과 그 응답 예시 |

패킷이 실제로 버려지는지는 이 테스트로 알 수 없습니다. 그 확인은 아래 자체 시험과 실습망에서
합니다.

## 자체 시험이 하는 일

`selftest.sh`와 `selftest.ps1`은 설정과 서비스를 읽기만 하고 바꾸지 않습니다. 예외는 차단
시험 하나입니다. 문서 예시용으로 예약된 주소 `203.0.113.250`(RFC 5737, 실제로 쓰는 곳이
없음)을 2분짜리 차단으로 넣었다가 바로 지웁니다.

| 항목 | 확인하는 것 |
|---|---|
| system | 배포판, 커널, Python 버전, 가상화 여부, 필수 패키지 |
| config | 설정 파일을 읽을 수 있는지, 설정된 인터페이스가 실제로 있는지 |
| services / tasks | `hyeongid`와 함께 설치한 서비스가 실행 중인지 |
| enforcement | 차단 목록에 넣고 지우는 과정이 실제로 되는지 |
| detection | 경보 형식을 읽을 수 있는지, 경보 파일이 쌓이는지 |
| capture | 학습용 수집 파일이 최근에 쓰였는지 |
| check | 이 컴퓨터의 DNS 서버와 게이트웨이를 읽을 수 있는지, Ollama에 연결되는지 |

`FAIL`이 0이면 통과입니다. `WARN`은 아직 경보가 없거나 Ollama가 없는 것처럼, 환경에 따라
생길 수 있는 상태입니다.

## 경보 시험

설치 직후에는 경보가 없어서 Suricata의 경보가 Pyraspis까지 오는지 확인할 수 없습니다. 아래
명령은 `uid=0(root)`라는 글자를 담은 UDP 패킷 하나를 문서 예시용 주소 `192.0.2.1`(RFC 5737,
실제로 쓰는 곳이 없음)로 보냅니다. Suricata의 기본 규칙(ET Open) 가운데 이 글자를 찾는 규칙
(sid 2100498)이 경보를 하나 냅니다. 바깥 사이트에 기대지 않으므로 인터넷이 없는 실습망에서도
됩니다.

```bash
bash -c 'echo "uid=0(root) gid=0(root) groups=0(root)" > /dev/udp/192.0.2.1/9'
sleep 10
sudo grep -c '"event_type":"alert"' /var/log/suricata/eve.json
sudo journalctl -u hyeongid --since "-1 min" | grep -F "[skip]"
sudo hyeongi report
```

- 경보 수가 1 늘어나면 Suricata가 패킷을 보고 규칙을 적용하는 것입니다.
- `hyeongid` 기록에 `[skip]`과 이 컴퓨터의 주소가 나오면 Pyraspis가 그 경보를 읽은 것입니다.
  패킷을 보낸 쪽이 이 컴퓨터 자신이라서 차단 대상에는 넣지 않고 예외로 기록합니다.
- 보고서에는 경보 1건, 차단 대상 IP 0개로 나옵니다.

이 시험은 경보가 Pyraspis까지 오는 길만 확인합니다. 차단 목록에 넣고 지우는 과정은 위의 자체
시험이 확인하고, 차단 대상을 LLM이 검토하는 단계는 바깥 주소에서 온 경보가 있어야 볼 수
있습니다.

Suricata를 막 시작했다면 규칙을 다 읽을 때까지 기다린 뒤에 시험합니다.
`/var/log/suricata/suricata.log`에 `Engine started`가 찍히면 준비된 것입니다.

3.0.0rc57까지 이 문서가 안내한 시험 주소(`testmynids.org/uid/index.html`)는 2026년 12월에
확인했을 때 시험용 내용 대신 일반 웹페이지를 돌려주어서 경보가 나지 않았습니다.
