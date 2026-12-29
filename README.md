# 오버워치 넥슨 리눅스 실행 오류 `0xE01300B0` 해결

2026년 8월 12일 넥슨 이관 이후 리눅스(Proton/Wine)에서 오버워치가 실행되지 않고
블리자드 오류 **`0xE01300B0`** 이 뜨는 문제의 해결 스크립트입니다.

**한국어** · [English](README.en.md)

## 증상

- 배틀넷에서 오버워치 실행 → 아래 두 개의 오류창이 순서대로 뜸 (내부 예외는 `0xC06D007E`)
- 재설치, 검사 및 복구, Proton 버전 변경, 셰이더 캐시 삭제 — 전부 무효
- 넥슨 이관 직전까지는 같은 환경에서 정상 플레이됐음

**오류창 1** — 제목 `오버워치`

```
Overwatch has encountered a critical error during startup.
Please reinstall the game and try again.
```

**오류창 2** — 제목 `오버워치`

```
설치한 파일에 문제가 있습니다. 문제가 지속되면 게임을 다시 설치해 주십시오.
(0xE01300B0)

블리자드와 이 문제에 대해 논의할 때 아래의 신고 ID를 사용하십시오.
```

괄호 안의 코드가 `0xE01300B0` 이 아니면 원인이 다를 수 있습니다.

증상이 다르면(로그인은 되는데 매치가 안 잡힌다든가, 그래픽이 깨진다든가)
이 문제가 아닙니다.

## 준비물

```bash
sudo dnf install bubblewrap openssl python3     # Fedora
sudo apt install bubblewrap openssl python3     # Ubuntu / Debian
sudo pacman -S bubblewrap openssl python        # Arch
sudo zypper install bubblewrap openssl python3  # openSUSE
```

`bubblewrap`(`bwrap`)은 대부분 Steam과 함께 이미 깔려 있습니다.

## 1단계 — 설치

```bash
git clone https://github.com/seolcu/overwatch-nexon-linux-fix.git
cd overwatch-nexon-linux-fix
chmod +x overwatch-nexon-linux-fix.sh
./overwatch-nexon-linux-fix.sh install
```

`install` 이 하는 일은 두 가지입니다.

1. **오버워치 Wine 프리픽스를 찾습니다.** Steam(비스팀 게임), Lutris, Bottles,
   Heroic, 순정 wine 위치를 훑어 `gamescale64.dll` 이 있는 프리픽스를 찾습니다.
2. **교차서명 인증서를 프리픽스에 넣고, 신뢰 목록을 만듭니다.** 프리픽스
   레지스트리는 수정 전에 `system.reg.bak-overwatch-nexon-fix` 로 백업하고, 백업하지
   못하면 바꾸지 않고 멈춥니다.
   신뢰 목록은 `~/.local/share/overwatch-nexon-fix/certs` 에 생성되며 시스템은
   건드리지 않습니다.

성공하면 프리픽스 경로와 함께 런처별 설정 방법을 출력합니다.

### 프리픽스를 못 찾는 경우

프리픽스가 홈 디렉토리 밖(외장 드라이브 등)에 있거나 흔치 않은 위치라면
직접 지정하세요.

```bash
# 먼저 찾아보고
find ~ / -name gamescale64.dll 2>/dev/null

# 나온 경로에서 위로 올라가 system.reg 가 있는 디렉토리가 프리픽스입니다
OW_PREFIX=/경로/to/prefix ./overwatch-nexon-linux-fix.sh install
```

프리픽스가 여러 개 나오면 어느 것인지 알려 주고 멈춥니다. `OW_PREFIX` 로
하나를 골라 주세요.

## 2단계 — 런처에 실행 래퍼 등록

인증서만 넣어서는 안 됩니다. **게임을 실행할 때마다 래퍼를 거쳐야** 합니다.
신뢰 목록 교체가 실행된 프로세스에만 적용되기 때문입니다(그래서 시스템이
안전합니다).

래퍼는 게임이 프리픽스에 다시 넣은 자체서명 인증서도 실행할 때마다 지웁니다.
`OW_PREFIX` 를 지정하면 그곳만, 없으면 `install` 한 모든 프리픽스와 런처가
`STEAM_COMPAT_DATA_PATH`·`WINEPREFIX` 로 넘긴 프리픽스를 확인합니다. 이전 버전은 마지막
프리픽스만 기록했으므로, 여러 곳에 설치했다면 곳마다 `install` 을 한 번 다시 실행하세요.
설치 기록은 있지만 교차서명 인증서가 없는 곳(런처가 프리픽스를 다시 만든 경우 등)은
경고합니다.
`install` 하지 않은 프리픽스의 레지스트리는 바꾸지 않고, 경고만 한 뒤 명령을 그대로
실행합니다. 이때는 픽스가 동작하지 않으니 먼저 `install` 하세요. 프리픽스를 정하지
못하거나 인증서를 지우지 못해도 경고한 뒤 실행합니다. 이미 실행 중인 Wine 세션이 있으면
프리픽스는 확인하지 않고, 그 세션에 대해서만 경고합니다.

래퍼 명령은 어느 런처에서든 같습니다.

```
/전체/경로/overwatch-nexon-linux-fix.sh run <원래 실행 명령>
```

전체 경로는 `install` 출력이나 `./overwatch-nexon-linux-fix.sh status` 에서
확인할 수 있습니다. 경로에 공백이 있으면 따옴표로 감싸야 합니다(출력되는 명령에는
이미 적용돼 있습니다. Heroic 의 래퍼 입력란에는 따옴표 없이 경로를 넣으세요).
아래에서 본인이 쓰는 런처를 찾으세요.

### Steam에 비스팀 게임으로 추가한 경우 ✅ 검증됨

배틀넷 바로가기 우클릭 → **속성** → **실행 옵션**:

```
/전체/경로/overwatch-nexon-linux-fix.sh run %command%
```

`%command%` 를 빼먹으면 안 됩니다.

### Lutris

게임 우클릭 → **Configure** → **System options** → **Command prefix**:

```
/전체/경로/overwatch-nexon-linux-fix.sh run
```

`run` 까지만 넣습니다. Lutris가 뒤에 실제 명령을 붙여 줍니다.
(System options가 안 보이면 우측 하단 **Advanced** 토글을 켜세요.)

umu-launcher(`umu-run`)를 쓰는 구성에서도 그대로 동작합니다 — 래퍼가 바깥이고
umu/pressure-vessel 컨테이너가 그 안에 생기면 됩니다. 다만 **실행을 누르기 전에 배틀넷이
떠 있으면 안 됩니다.** 기존 인스턴스로 실행이 넘어가면 게임이 래퍼 밖에서 뜨는데,
Lutris 로그에는 래퍼가 정상적으로 보입니다.

### Heroic Games Launcher

게임 **Settings** → **Advanced** → **Wrapper command / 래퍼 명령**에 추가:

```
/전체/경로/overwatch-nexon-linux-fix.sh run
```

### Bottles

Bottles에는 명령 래퍼 필드가 없습니다. 터미널에서 실행하세요.

```bash
/전체/경로/overwatch-nexon-linux-fix.sh run \
  bottles-cli run -b "보틀이름" -p "Battle.net"

# Flatpak 버전이면
/전체/경로/overwatch-nexon-linux-fix.sh run \
  flatpak run --command=bottles-cli com.usebottles.bottles run -b "보틀이름" -p "Battle.net"
```

매번 치기 번거로우면 위 명령을 `.desktop` 파일이나 셸 별칭으로 만들어 두세요.
터미널 실행이 싫다면 아래 **대안** 을 보세요.

### 순정 wine (터미널에서 직접 실행)

원래 쓰던 명령 앞에 붙이기만 하면 됩니다.

```bash
/전체/경로/overwatch-nexon-linux-fix.sh run \
  env WINEPREFIX=~/.wine wine "C:\\Program Files (x86)\\Battle.net\\Battle.net Launcher.exe"
```

### 대안 — 래퍼를 쓸 수 없을 때

Bottles를 GUI로만 쓰거나, Flatpak 샌드박스 때문에 `bwrap` 중첩이 막히는 경우엔
시스템 신뢰 목록에서 자체서명 인증서를 직접 제외할 수 있습니다.

> ⚠️ **주의할 점 둘**
> - **시스템 전체에 영향을 줍니다.** 브라우저 등 다른 프로그램의 TLS 검증에도
>   적용됩니다. 대부분의 서버는 교차인증서를 함께 보내므로 실사용에 문제는
>   거의 없지만, 래퍼 방식보다 위험합니다.
> - **Steam으로 실행하는 경우엔 효과가 없습니다.** Steam 런타임 컨테이너는
>   호스트가 아니라 자체 런타임 이미지의 인증서를 쓰기 때문입니다. Steam
>   사용자는 반드시 래퍼를 써야 합니다.

```bash
# 제외할 인증서를 꺼냅니다
./overwatch-nexon-linux-fix.sh export-root ./g4.pem

# Fedora / RHEL 계열
sudo cp ./g4.pem /etc/pki/ca-trust/source/blacklist/
sudo update-ca-trust

# Debian / Ubuntu 계열 — 아래 줄 앞에 ! 를 붙이고 저장
sudo sed -i 's|^mozilla/DigiCert_Trusted_Root_G4.crt|!&|' /etc/ca-certificates.conf
sudo update-ca-certificates
```

이 경우에도 **1단계(`install`)는 필요합니다.** 교차서명 인증서가 프리픽스에
들어가야 하기 때문입니다.

되돌리려면 Fedora는 blacklist에서 파일을 지우고, Debian은 `!` 를 떼고
각각 `update-ca-trust` / `update-ca-certificates` 를 다시 실행합니다.

## 확인

```bash
./overwatch-nexon-linux-fix.sh status
```

```
프리픽스 / prefix        : /home/사용자/.local/share/Steam/steamapps/compatdata/…/pfx
교차서명 인증서 / cert   : 설치됨 installed ✓
신뢰 목록 / trust list   : 정상 ok ✓ (292 files)
```

셋 다 ✓ 이고 런처에 래퍼를 넣었다면 게임을 실행하세요.

문제가 생기면 `status` 대신 **`doctor`** 를 쓰세요. 파일이 있는지만 보는 게 아니라
신뢰 목록·래퍼 네임스페이스·프리픽스 레지스트리를 실제로 검증합니다.

```bash
./overwatch-nexon-linux-fix.sh doctor
```

```
1. 호스트 신뢰 목록 / host trust list
  ✓ 자체서명 G4 제외됨
  ✓ 핀 대상 루트 DigiCert Assured ID Root CA 있음
  ✓ 교차인증서 → 핀 루트 검증 성공
2. 래퍼 네임스페이스 / inside the wrapper
  ✓ 네임스페이스 안 신뢰 목록에서 자체서명 G4 제외됨
3. Wine 프리픽스 / Wine prefix
  ✓ 교차서명 인증서가 CA 저장소에 정상 등록됨
  ✓ 프리픽스 Root 에 자체서명 G4 없음
4. 실행 중인 세션 / running sessions
  ✓ 래퍼 밖에서 실행 중인 프로세스 없음
```

`doctor` 는 ✗ 항목이 하나라도 있으면 종료 코드 `1` 로, 없으면 `0` 으로 끝납니다.
`!` 경고는 실패로 치지 않습니다.

마지막 **5. 환경** 항목은 이슈를 남길 때 그대로 붙여 주시면 됩니다.

## 문제 해결

**`install` 이 "wineserver 가 실행 중" 이라며 멈춥니다**
게임·배틀넷·런처·Steam을 모두 종료하세요. 그래도 남아 있으면
`pkill -x wineserver` 로 정리한 뒤 다시 실행합니다.

**"자체서명 DigiCert Trusted Root G4 를 찾지 못했습니다"**
배포판이 이미 그 인증서를 신뢰 목록에서 뺐다는 뜻입니다. 그렇다면 신뢰 목록
교체가 필요 없으니, 1단계만 하고 래퍼 없이 실행해 보세요.

**래퍼를 넣었는데 여전히 `0xE01300B0`**

먼저 `./overwatch-nexon-linux-fix.sh doctor` 를 돌리세요. ✗ 가 나온 항목이 원인입니다.
전부 ✓ 인데도 실패한다면 아래를 순서대로 확인하세요.

- **배틀넷이 이미 떠 있지 않은지.** 래퍼 밖에서 시작된 세션에는 픽스가 적용되지 않습니다.
  런처가 "실행"을 기존 배틀넷 인스턴스에 넘기면 게임도 그쪽에서 뜨는데, 런처 로그에는
  래퍼가 정상적으로 보여서 알아채기 어렵습니다. 전부 종료하고 다시 시도하세요.
  ```bash
  pkill -f Battle.net; pkill -x wineserver
  ```
- Steam이라면 실행 옵션에 `%command%` 가 들어갔는지 확인하세요.
- Flatpak Steam/Bottles/Heroic이라면 샌드박스 안에서 `bwrap` 중첩이 막혔을 수
  있습니다. `doctor` 의 **2. 래퍼 네임스페이스** 가 ✗ 로 나옵니다. 네이티브 패키지를
  쓰거나 위 **대안** 을 시도하세요.
- 시스템 CA 번들이 갱신되면 신뢰 목록이 자동 재생성되지만, 강제로 다시 만들려면
  `rm -rf ~/.local/share/overwatch-nexon-fix/certs` 후 `install` 을 실행하세요.
- 그래도 안 되면 **애초에 원인이 다를 수 있습니다.** `0xE01300B0` 은 블리자드가 "설치
  파일에 문제가 있다"는 뜻으로 두루 쓰는 코드이고, 이 스크립트가 다루는 것은 그중
  인증서 체인 경로 하나입니다. 내부 예외가 `0xC06D007E` 가 맞는지 확인해 주세요.
  ```bash
  # Steam 실행 옵션 앞에 붙여 실행한 뒤
  PROTON_LOG="+timestamp,+pid,+tid,+seh,+chain,+crypt,+wintrust" %command%
  grep -n 'c06d007e' ~/steam-*.log
  ```
  `c06d007e` 가 안 나오면 이 문제가 아닙니다. `doctor` 출력과 함께 이슈로 알려 주세요.

**`system.reg` 를 직접 grep 했더니 자체서명 G4 지문이 아직 나옵니다**
정상입니다. `Software\Wine\HostImportedCertificates` 와 그 32비트 뷰
(`Wow6432Node`)에 남는 두 건은 Wine 내부 장부일 뿐 신뢰 저장소가 아닙니다.
실제 신뢰 저장소인 `SystemCertificates\Root\Certificates\...` 항목만 없으면 됩니다
(그건 `doctor` 가 확인해 줍니다). 자세한 내용은
[`docs/ANALYSIS.md`](docs/ANALYSIS.md) 의 §6 을 보세요.

**증상이 다릅니다 (로그인 실패, 매치 안 잡힘 등)**
이 문제가 아닙니다. 이 스크립트는 게임이 아예 뜨지 않는 `0xE01300B0` 만 다룹니다.

## 되돌리기

```bash
./overwatch-nexon-linux-fix.sh uninstall
```

프리픽스 레지스트리에서 스크립트가 바꾼 인증서 항목만 백업을 기준으로 되돌리고
신뢰 목록을 지웁니다. `install` 이후에 기록된 것을 포함해 나머지 레지스트리는 그대로
둡니다. 백업에도 교차서명 인증서가 있으면 설치 전부터 있던 것일 수 있어 남겨 두고
알려 줍니다.

`install` 을 여러 프리픽스에 했다면 `uninstall` 한 번으로 기록된 곳을 모두 되돌립니다.
`OW_PREFIX` 를 지정하면 그곳만 되돌립니다. 되돌리지 않은 곳이 남으면 목록을 출력하고
신뢰 목록과 기록을 남기며, 없거나 접근할 수 없어 실패한 곳이 있으면 종료 코드 `1` 로
끝납니다. 이전 버전은 마지막 프리픽스만 기록했으므로, 그 전에 설치한 곳은 자동 탐색으로
찾으면 안내만 합니다. 출력된 명령으로 되돌리세요. 탐색 위치 밖의 프리픽스는 알려 주지
못하니 `OW_PREFIX` 로 직접 지정해야 합니다.

백업 파일이 비었거나 손상됐어도(이전 버전이 디스크 부족 때 남길 수 있음) `uninstall` 은 교차서명
인증서를 지웁니다. 인증서는 있는데 자체서명 인증서가 없어 원래 상태를 되돌릴 수 없는
경우에만 종료 코드 `1` 로 알립니다(`install` 도 이 상태를 경고합니다). 온전한 백업 사본이
있으면 그 파일을 바꾼 뒤, 없으면 그대로 `uninstall` 을 한 번 더 실행해 기록을 정리하세요.
원래 상태를 아직 알 수 있으면 `install` 과 `run` 이 새로 백업하고, 손상된
파일은 `system.reg.bak-overwatch-nexon-fix.damaged`(이미 있으면 뒤에 `.1`, `.2` …)로 남겨
둡니다. 남기지 못하면 알립니다. 값이 완성된 자리에서 잘린 백업은 줄 중간이라도 정상 파일과
구별할 수 없어 알리지 못합니다. 다만 자체서명 인증서 항목 안에서 잘린 것은 알아챕니다.

프리픽스를 옮겼거나 지웠다면 옛 경로의 기록이 남아 `uninstall` 이 계속 실패합니다.
옮긴 곳은 `OW_PREFIX=새경로 ... uninstall` 로 되돌리고, 옛 기록은 아래 명령으로 지웁니다.

```bash
./overwatch-nexon-linux-fix.sh forget /옛/프리픽스/경로
```

`forget` 은 그 경로의 기록만 지우고 프리픽스는 되돌리지 않습니다. 외장 드라이브처럼
잠시 접근할 수 없는 곳이라면, 다시 연결한 뒤 `uninstall` 하세요. 마지막 기록을 지우면
신뢰 목록도 함께 지웁니다.

설치 기록(`~/.local/share/overwatch-nexon-fix/prefixes`)을 읽을 수 없거나 비었거나
잘렸으면 `install`, `uninstall`, `forget` 은 아무것도 바꾸지 않고 종료 코드 `1` 로
끝납니다. 출력된 안내대로 권한을 고치거나, 손상된 기록을 옮겨 둔 뒤 설치했던
프리픽스마다 `OW_PREFIX=경로 ... uninstall`(계속 쓰려면 `install`)을 실행하세요.
`run` 은 이때도 막지 않습니다.

`install`, `uninstall`, `forget` 은 한 번에 하나씩 실행됩니다. 동시에 실행하면 앞의 것이
끝나기를 기다리고, 2분이 지나면 아무것도 바꾸지 않고 종료 코드 `1` 로 끝납니다. `run` 은
기다리지 않습니다. 잠금을 지원하지 않는 파일시스템에서는 경고만 하니 동시에 실행하지 마세요.

**런처의 실행 옵션/래퍼 설정에서도 스크립트를 지워 주세요.**

## 무엇을 하는 스크립트인가

게임은 `gamescale64.dll` 의 서명을 검증하면서 **인증서 체인의 최상단 루트**가
특정 인증서인지까지 확인합니다. 그런데 Wine이 만드는 체인이 윈도우보다 한 칸
짧게 끝나서 이 검사가 실패합니다.

```
윈도우 :  NEXON → G4 코드서명 CA → G4(교차서명본) → DigiCert Assured ID Root CA  ✓
Wine   :  NEXON → G4 코드서명 CA → G4(자체서명본) ■ 종료                          ✗
```

스크립트는 윈도우와 같은 체인이 만들어지도록 공개 교차서명 인증서를 프리픽스에
추가하고, 게임에 보여주는 신뢰 목록에서 자체서명본을 제외합니다.

**서명 검사를 무력화하는 게 아니라 정상적으로 통과시키는 것입니다.** DLL은 진짜
NEXON Korea Corporation 서명 정품이고 그대로 검증됩니다. 게임 파일을 수정하지
않고, 안티치트를 건드리지 않으며, 시스템 신뢰 저장소도 바꾸지 않습니다.

📄 **자세한 원인 분석은 [`docs/ANALYSIS.md`](docs/ANALYSIS.md)** 에 있습니다.
디스어셈블 결과, 인증서 체인 비교, 실패한 시도 목록, Wine 업스트림 이슈까지
정리했습니다.

## 확인된 환경

| | |
|---|---|
| 배포판 | Fedora 44, 커널 7.1.8, KDE Plasma (Wayland) |
| GPU | AMD Radeon RX 7700 XT, Mesa 26.1.6 (RADV) |
| Proton | GE-Proton11-5 / Proton Experimental 11.0, Steam Linux Runtime (steamrt4) |
| 실행 방식 | 배틀넷 런처를 Steam에 비스팀 게임으로 등록 |
| 결과 | 게임 실행 → 로그인 → **매치 진입까지 정상** |

Lutris·Heroic·Bottles·순정 wine 설정은 **직접 검증하지 못했습니다.** 원리는
동일하므로 동작할 것으로 보지만, 각 런처의 설정 항목 이름은 버전에 따라 다를 수
있습니다. 되거나 안 되면 이슈로 알려 주시면 문서에 반영하겠습니다.

## 더 보기

검증 환경을 포함한 요약과 다른 리눅스·셀프호스팅 문제 해결 노트는 [blog.seolcu.com](https://blog.seolcu.com/projects/overwatch-nexon-linux-fix/)에 정리되어 있습니다.
도움이 되었다면 ⭐ Star나 [GitHub Sponsors](https://github.com/sponsors/seolcu)로 응원해 주세요.

## 라이선스 / License

[MIT](LICENSE). 자유롭게 퍼가고 수정하세요. 저작권 표시만 남겨 주세요.

스크립트에 내장된 DigiCert 교차서명 인증서는 DigiCert가 배포하는 공개 CA
인증서이며 MIT 적용 대상이 아닙니다. [NOTICE](NOTICE) 참조.

<sub>
키워드: 오버워치 리눅스, 오버워치 넥슨 리눅스, 오버워치 0xE01300B0, 0xC06D007E,
오버워치 프로톤 실행 안됨, 배틀넷 리눅스, gamescale64.dll, 스팀덱 오버워치,
Overwatch Linux fix, Overwatch Nexon Korea Proton, Overwatch 0xE01300B0,
Battle.net Proton, Steam Deck Overwatch, Wine certificate chain, DigiCert Trusted Root G4.
오류 메시지: "설치한 파일에 문제가 있습니다. 문제가 지속되면 게임을 다시 설치해 주십시오.",
"블리자드와 이 문제에 대해 논의할 때 아래의 신고 ID를 사용하십시오.",
"Overwatch has encountered a critical error during startup. Please reinstall the game and try again."
</sub>
