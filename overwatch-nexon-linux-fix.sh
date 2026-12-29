#!/usr/bin/env bash
#
# 오버워치(넥슨 한국 서비스) 리눅스 실행 오류 0xE01300B0 해결
# Fix for Overwatch (Nexon KR) failing to launch on Linux — Blizzard error 0xE01300B0
#
#   Overwatch.exe verifies gamescale64.dll's Authenticode signature and pins the
#   SHA-1 of the certificate chain's ROOT to DigiCert Assured ID Root CA.
#   Windows reaches that root through the cross-signed "DigiCert Trusted Root G4";
#   Wine stops one certificate short at the self-signed G4, so the pin fails.
#
#   This installs the (public) cross-signed certificate into the Wine prefix and
#   presents the game a trust list without the self-signed G4, so the chain has to
#   continue up to the pinned root — the same chain Windows builds.
#
#   It does NOT patch the game, disable the signature check, or touch anti-cheat.
#   The trust list swap applies only inside a mount namespace for the launched
#   process; the host trust store is never modified.
#
# 라이선스: MIT (LICENSE 참조). 내장된 DigiCert 교차서명 인증서는 적용 대상이
#           아닙니다 — NOTICE 참조.
# Copyright (c) 2026 seolcu

set -euo pipefail

# ── 상수 ──────────────────────────────────────────────────────────────────
# 자체서명 DigiCert Trusted Root G4. Wine이 체인을 여기서 끊으므로,
# 게임에 보여주는 신뢰 목록에서 이 인증서만 제외한다.
SELF_SIGNED_G4="DDFB16CD4931C973A2037D3FC83A4D7D775D05E4"
# 교차서명 DigiCert Trusted Root G4 (DigiCert Assured ID Root CA가 서명).
# 윈도우 저장소에는 있고 리눅스 CA 번들에는 없는 바로 그 인증서.
CROSS_G4="A99D5B79E9F1CDA59CDAB6373169D5353F5874C6"
# 게임이 하드코딩해 둔 핀 값 — 체인의 끝이 반드시 이 인증서여야 한다.
# 신뢰 목록에 이게 없으면 앵커 자체가 없어서 체인이 한 칸 더 올라갈 수 없다.
PINNED_ROOT="0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43"
# Steam Linux Runtime(pressure-vessel)이 PRESSURE_VESSEL_IMPORT_CA_CERTS=1일 때
# 호스트 /etc/ssl/certs 를 실제로 신뢰할지 판단하는 하드코딩된 존재 확인용 파일 이름
# 이다(pressure-vessel-wrap 바이너리 문자열: "244b5494.0", "Not importing host CA
# certificates: %s"). 이 파일(c_rehash 해시 244b5494 = DigiCert High Assurance EV
# Root CA)이 신뢰 목록에 없으면 임포트 자체를 건너뛰고 런타임 자체 번들(자체서명 G4
# 포함)로 조용히 대체한다 — 우리가 호스트/프리픽스 쪽을 아무리 정확히 고쳐도 이 파일
# 하나가 없으면 전부 무효가 된다. 배포판이 이 루트를 뺀 경우에만 폴백으로 쓴다.
PRESSURE_VESSEL_SENTINEL="5FB7EE0633E259DBAD0C4C9AE6D38F1A61C7DC25"

STATE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/overwatch-nexon-fix"
CERTDIR="$STATE_DIR/certs"
SELF="$(readlink -f "${BASH_SOURCE[0]}")"

msg()  { printf '\033[1;32m▶\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m✗\033[0m %s\n' "$*" >&2; exit 1; }

# 교차서명 인증서 (공개 DigiCert 인증서, DER/base64)
read -r -d '' CROSS_G4_B64 <<'CERT_EOF' || true
MIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0BAQwFADBlMQswCQYDVQQG
EwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSQw
IgYDVQQDExtEaWdpQ2VydCBBc3N1cmVkIElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzEx
MTA5MjM1OTU5WjBiMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQL
ExB3d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwggIi
MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz7MKnJS7JIT3yithZ
wuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS5F/WBTxSD1Ifxp4VpX6+n6lXFllV
cq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe
7FsavOvJz82sNEBfsXpm7nfISKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4Da
tpGYQJB5w3jHtrHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14
Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2h4mXaXpI8OCi
EhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt6zPZxd9LBADMfRyVw4/3IbKy
Ebe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPRiQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUO
UlFHdL4mrLZBdd56rF+NP8m800ERElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVf
nSD8oR7FwI+isX4KJpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYDVR0TAQH/BAUwAwEB
/zAdBgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYDVR0jBBgwFoAUReuir/SSy4IxLVGL
p6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkGCCsGAQUFBwEBBG0wazAkBggrBgEFBQcwAYYYaHR0
cDovL29jc3AuZGlnaWNlcnQuY29tMEMGCCsGAQUFBzAChjdodHRwOi8vY2FjZXJ0cy5kaWdpY2Vy
dC5jb20vRGlnaUNlcnRBc3N1cmVkSURSb290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6
Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmwwEQYDVR0gBAow
CDAGBgRVHSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+go3QbPbYW1/e/Vwe9mqyhhyzs
hV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0/4C5+KH38nLeJLxSA8hO0Cre+i1Wz/n096ww
epqLsl7Uz9FDRJtDIeuWcqFItJnLnU+nBgMTdydE1Od/6Fmo8L8vC6bp8jQ87PcDx4eo0kxAGTVG
amlUsLihVo7spNU96LHc/RzY9HdaXFSMb++hUD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgi
wbJZ9VVrzyerbHbObyMt9H5xaiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9Xql4o4rmU
CERT_EOF

# 핀 대상 루트 DigiCert Assured ID Root CA (공개 DigiCert 인증서, DER/base64).
# 배포판이 신뢰 목록에서 이 루트를 빼 버린 경우에만 폴백으로 사용한다.
read -r -d '' ASSURED_ID_ROOT_B64 <<'CERT_EOF' || true
MIIDtzCCAp+gAwIBAgIQDOfg5RfYRv6P5WD8G/AwOTANBgkqhkiG9w0BAQUFADBlMQswCQYDVQQG
EwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSQw
IgYDVQQDExtEaWdpQ2VydCBBc3N1cmVkIElEIFJvb3QgQ0EwHhcNMDYxMTEwMDAwMDAwWhcNMzEx
MTEwMDAwMDAwWjBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQL
ExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1cmVkIElEIFJvb3QgQ0Ew
ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCtDhXO5EOAXLGH87dg+XESpa7cJpSIqvTO
9SA5KFhgDPiA2qkVlTJhPLWxKISKityfCgyDF3qPkKyK53lTXDGEKvYPmDI2dsze3Tyoou9q+yHy
UmHfnyDXH+Kx2f4YZNISW1/5WBg1vEfNoTb5a3/UsDg+wRvDjDPZ2C8Y/igPs6eD1sNuRMBhNZYW
/lmci3Zt1/GiSw0r/wty2p5g0I6QNcZ4VYcgoc/lbQrISXwxmDNsIumH0DJaoroTghHtORedmTpy
oeb6pNnVFzF1roV9Iq4/AUaG9ih5yLHa5FcXxH4cDrC0kqZWs72yl+2qp/C3xag/lRbQ/6GW6whf
GHdPAgMBAAGjYzBhMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRF
66Kv9JLLgjEtUYunpyGd823IDzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzANBgkq
hkiG9w0BAQUFAAOCAQEAog683+Lt8ONyc3pklL/3cmbYMuRCdWKuh+vy1dneVrOfzM4UKLkNl2Bc
EkxY5NM9g0lFWJc1aRqoR+pWxnmrEthngYTffwk8lOa4JiwgvT2zKIn3X/8i4peEH+ll74fg38Fn
SbNd67IJKusm7Xi+fT8r87cmNW1fiQG2SVufAQWbqz0lwcy2f8Lxb4bG+mRo64EtlOtCt/qMHt1i
8b5QZ7dsvfPxH2sMNgcWfzd8qVttevESRmCD1ycEvkvOl77DZypoEd+A5wwzZr8TDRRu838fYxAe
+o0bJW1sj6W3YQGx0qMmoRBxna3iw/nDmVG3KwcIzi7mULKn+gpFL6Lw8g==
CERT_EOF

# pressure-vessel 의 호스트-임포트 존재 확인용 루트 DigiCert High Assurance EV Root CA
# (공개 DigiCert 인증서, DER/base64). 배포판이 신뢰 목록에서 이 루트를 빼 버린
# 경우에만 폴백으로 쓴다.
read -r -d '' PRESSURE_VESSEL_SENTINEL_B64 <<'CERT_EOF' || true
MIIDxTCCAq2gAwIBAgIQAqxcJmoLQJuPC3nyrkYldzANBgkqhkiG9w0BAQUFADBsMQswCQYDVQQG
EwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSsw
KQYDVQQDEyJEaWdpQ2VydCBIaWdoIEFzc3VyYW5jZSBFViBSb290IENBMB4XDTA2MTExMDAwMDAw
MFoXDTMxMTExMDAwMDAwMFowbDELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZ
MBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTErMCkGA1UEAxMiRGlnaUNlcnQgSGlnaCBBc3N1cmFu
Y2UgRVYgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMbM5XPm+9S75S0t
Mqbf5YE/yc0lSbZxKsPVlDRnogocsF9ppkCxxLeyj9CYpKlBWTrT3JTWPNt0OKRKzE0lgvdKpVMS
OO7zSW1xkX5jtqumX8OkhPhPYlG++MXs2ziS4wblCJEMxChBVfvLWokVfnHoNb9Ncgk9vjo4UFt3
MRuNs8ckRZqnrG0AFFoEt7oT61EKmEFBIk5lYYeBQVCmeVyJ3hlKV9Uu5l0cUyx+mM0aBhakaHPQ
NAQTXKFx01p8VdteZOE3hzBWBOURtCmAEvF5OYiiAhF8J2a3iLd48soKqDirCmTCv2ZdlYTBoSUe
h10aUAsgEsxBu24LUTi4S8sCAwEAAaNjMGEwDgYDVR0PAQH/BAQDAgGGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFLE+w2kD+L9HAdSYJhoIAu9jZCvDMB8GA1UdIwQYMBaAFLE+w2kD+L9HAdSY
JhoIAu9jZCvDMA0GCSqGSIb3DQEBBQUAA4IBAQAcGgaX3NecnzyIZgYIVyHbIUf4KmeqvxgydkAQ
V8GK83rZEWWONfqe/EW1ntlMMUu4kehDLI6zeM7b41N5cdblIZQB2lWHmiRk9opmzN6cN82oNLFp
myPInngiK3BD41VHMWEZ71jFhS9OMPagMRYjyOfiZRYzy78aG6A9+MpeizGLYAiJLQwGXFK3xPkK
mNEVX58Svnw2Yzi9RKR/5CYrCsSXaQ3pjOLAEFe4yHYSkVXySGnYvCoCWw9E1CAx2/S6cCZdkGCe
vEsXCS+0yx5DaMkHJ8HSXPfqIbloEpw8nL+e/IBcm2PN7EeqJSdnoDfzAIJ9VNep+OkuE6N36B9K
CERT_EOF

# ── 사전 점검 ─────────────────────────────────────────────────────────────
check_deps() {
    local cmds=("$@") missing=() c
    [ ${#cmds[@]} -eq 0 ] && cmds=(bwrap openssl python3 find)
    for c in "${cmds[@]}"; do
        command -v "$c" >/dev/null 2>&1 || missing+=("$c")
    done
    [ ${#missing[@]} -eq 0 ] && return
    die "필요한 명령이 없습니다 / missing commands: ${missing[*]}
   Fedora : sudo dnf install bubblewrap openssl python3
   Ubuntu : sudo apt install bubblewrap openssl python3
   Arch   : sudo pacman -S bubblewrap openssl python"
}

# ── 프리픽스 탐지 ─────────────────────────────────────────────────────────
# 사람마다 배틀넷을 설치한 방법이 다르다 (Steam 비스팀 게임, Lutris, Bottles,
# Heroic, 순정 wine …). 그래서 특정 런처의 경로를 가정하지 않고, 알려진 프리픽스
# 보관 위치들에서 gamescale64.dll 을 찾은 뒤 그 위로 올라가며 system.reg 이 있는
# 디렉토리(= Wine 프리픽스)를 찾아낸다.
prefix_of() {
    local d; d="$(dirname "$1")"
    while [ "$d" != "/" ]; do
        # 심볼릭 링크를 풀어 정규 경로로 돌려준다. ~/.steam/root 와 ~/.steam/steam
        # 은 보통 ~/.local/share/Steam 을 가리키는 링크라, 정규화하지 않으면 같은
        # 프리픽스가 여러 개로 잡힌다.
        [ -f "$d/system.reg" ] && { readlink -f "$d"; return 0; }
        d="$(dirname "$d")"
    done
    return 1
}

search_roots() {
    local r p
    {
        # Steam (네이티브 / Flatpak / 추가 라이브러리 폴더)
        for r in "$HOME/.local/share/Steam" "$HOME/.steam/steam" "$HOME/.steam/root" \
                 "$HOME/.var/app/com.valvesoftware.Steam/data/Steam"; do
            [ -d "$r/steamapps/compatdata" ] && echo "$r/steamapps/compatdata"
            if [ -f "$r/steamapps/libraryfolders.vdf" ]; then
                while IFS= read -r p; do
                    [ -d "$p/steamapps/compatdata" ] && echo "$p/steamapps/compatdata"
                done < <(grep -oE '"path"[[:space:]]+"[^"]+"' "$r/steamapps/libraryfolders.vdf" 2>/dev/null \
                         | sed 's/.*"\(.*\)"$/\1/' | sed 's/\\\\/\//g')
            fi
        done
        # Lutris / Heroic 기본 위치
        for r in "$HOME/Games" "$HOME/.local/share/lutris" \
                 "$HOME/.var/app/net.lutris.Lutris/data/lutris" \
                 "$HOME/.var/app/com.heroicgameslauncher.hgl/config/heroic/Prefixes"; do
            [ -d "$r" ] && echo "$r"
        done
        # Bottles
        for r in "$HOME/.local/share/bottles/bottles" \
                 "$HOME/.var/app/com.usebottles.bottles/data/bottles/bottles"; do
            [ -d "$r" ] && echo "$r"
        done
        # 순정 wine
        [ -d "$HOME/.wine" ] && echo "$HOME/.wine"
        [ -n "${WINEPREFIX:-}" ] && [ -d "$WINEPREFIX" ] && echo "$WINEPREFIX"
    } | while IFS= read -r r; do readlink -f "$r"; done | sort -u
}

# Steam 을 쓰는 경우 게임은 실제로 이 스크립트가 감싼 bwrap 이 아니라, 그 안에서
# 또 pressure-vessel(Steam Linux Runtime)이 만드는 중첩 컨테이너에서 돈다. 그
# 컨테이너는 자기만의 CA 번들을 갖고 있어서, PRESSURE_VESSEL_IMPORT_CA_CERTS=1 이
# 실제로 호스트 인증서를 받아들였는지는 raw bwrap 재실행만으로는 확인할 수 없다
# (doctor 의 2번 항목이 그동안 놓친 지점). 있으면 doctor 가 그 안에서도 재확인한다.
find_steam_runtime() {
    local r p d
    for r in "$HOME/.local/share/Steam" "$HOME/.steam/steam" "$HOME/.steam/root" \
             "$HOME/.var/app/com.valvesoftware.Steam/data/Steam"; do
        for d in "$r/steamapps/common"/SteamLinuxRuntime_sniper \
                 "$r/steamapps/common"/SteamLinuxRuntime_soldier \
                 "$r/steamapps/common"/SteamLinuxRuntime_scout \
                 "$r/steamapps/common"/SteamLinuxRuntime*; do
            [ -x "$d/run" ] && { echo "$d/run"; return 0; }
        done
        if [ -f "$r/steamapps/libraryfolders.vdf" ]; then
            while IFS= read -r p; do
                for d in "$p/steamapps/common"/SteamLinuxRuntime_sniper \
                         "$p/steamapps/common"/SteamLinuxRuntime_soldier \
                         "$p/steamapps/common"/SteamLinuxRuntime_scout \
                         "$p/steamapps/common"/SteamLinuxRuntime*; do
                    [ -x "$d/run" ] && { echo "$d/run"; return 0; }
                done
            done < <(grep -oE '"path"[[:space:]]+"[^"]+"' "$r/steamapps/libraryfolders.vdf" 2>/dev/null \
                     | sed 's/.*"\(.*\)"$/\1/' | sed 's/\\\\/\//g')
        fi
    done
    # umu-launcher(Lutris/Heroic 등에서 흔히 쓰는 독립 Steam Runtime 배포판)는
    # Steam 라이브러리가 아니라 ~/.local/share/umu/steamrt<N>/ 아래에 자기만의
    # 런타임을 둔다 — 레이아웃(run, pressure-vessel/)은 동일하다. 새 버전이
    # 먼저 오도록 내림차순으로 본다.
    for r in "${XDG_DATA_HOME:-$HOME/.local/share}/umu" \
             "$HOME/.var/app/com.usebottles.bottles/data/umu"; do
        [ -d "$r" ] || continue
        while IFS= read -r d; do
            [ -n "$d" ] && [ -x "$d/run" ] && { echo "$d/run"; return 0; }
        done < <(find "$r" -maxdepth 1 -type d -name 'steamrt*' 2>/dev/null | sort -rV)
    done
    return 1
}

find_prefixes() {
    local root dll
    while IFS= read -r root; do
        while IFS= read -r dll; do
            [ -n "$dll" ] && prefix_of "$dll" || true
        done < <(find "$root" -maxdepth 10 -name gamescale64.dll -type f 2>/dev/null)
    done < <(search_roots) | sort -u
}

resolve_prefix() {
    local found n
    if [ -n "${OW_PREFIX:-}" ]; then
        [ -f "$OW_PREFIX/system.reg" ] \
            || die "OW_PREFIX 가 Wine 프리픽스가 아닙니다 (system.reg 가 없습니다).
   OW_PREFIX is not a Wine prefix (no system.reg): $OW_PREFIX"
        readlink -f "$OW_PREFIX"; return
    fi

    found="$(find_prefixes)"
    n="$(printf '%s' "$found" | grep -c . || true)"

    if [ "$n" -eq 0 ]; then
        die "오버워치 프리픽스를 찾지 못했습니다 / Overwatch prefix not found.

   gamescale64.dll 이 있는 Wine 프리픽스를 찾지 못했습니다. 다음을 확인하세요:
     · 배틀넷으로 오버워치를 끝까지 설치했는지 (한 번은 실행해 봐야 파일이 생깁니다)
     · 프리픽스가 홈 디렉토리 밖(외장 드라이브 등)에 있지는 않은지

   직접 지정하려면 OW_PREFIX 로 프리픽스 경로를 넘기세요. 예:
     OW_PREFIX=~/Games/battlenet $(shell_path "$SELF") install

   프리픽스는 system.reg 파일이 들어 있는 디렉토리입니다. 이렇게 찾을 수 있습니다:
     find ~ -name gamescale64.dll 2>/dev/null"
    fi

    if [ "$n" -gt 1 ]; then
        warn "프리픽스가 여러 개 발견됐습니다 / multiple prefixes found:"
        printf '%s\n' "$found" | sed 's/^/     /' >&2
        die "OW_PREFIX 로 하나를 지정하세요 / pick one with OW_PREFIX."
    fi
    printf '%s' "$found"
}

# OW_PREFIX 가 명시되면 저장된 프리픽스보다 우선한다.
target_prefix() {
    if [ -n "${OW_PREFIX:-}" ]; then
        resolve_prefix
        return
    fi
    local pfx
    pfx="$(cat "$STATE_DIR/prefix" 2>/dev/null || true)"
    if [ -n "$pfx" ] && [ -f "$pfx/system.reg" ]; then
        printf '%s' "$pfx"
        return
    fi
    resolve_prefix
}

# install 한 프리픽스를 모두 기록한다. $STATE_DIR/prefix 는 마지막으로 설치한 곳 하나이고,
# $STATE_DIR/prefixes 는 설치 순서대로 적은 전체 목록이다. 경로에는 줄바꿈이나 UTF-8 이
# 아닌 바이트가 들어 있을 수 있어 목록은 NUL 로 구분하고 C 로캘로 읽는다.
# 이전 버전이 남긴 상태에는 prefix 만 있으며, 파일 내용 전체가 경로 하나다.
RECORDS=()

# $1 이 나머지 인자 중에 있는지
in_list() {
    local want="$1" item
    shift
    for item in "$@"; do
        [[ "$item" == "$want" ]] && return 0
    done
    return 1
}

# 기록을 바꾸는 명령(install, uninstall, forget)은 한 번에 하나만 실행한다. 읽고 고쳐 쓰는
# 사이에 다른 실행이 끼어들면 한쪽의 기록이 사라진다.
# - $STATE_DIR 는 uninstall 이 지우므로 그 상위 디렉토리를 잠근다. 잠금 파일은 남지 않는다.
# - 커널 잠금이라 강제 종료돼도 풀린다. 이 셸이 연 fd 에 걸리므로 끝날 때까지 유지된다.
# - run 은 기록을 읽기만 하고 게임을 기다리게 하면 안 되므로 잠그지 않는다.
# - 잠글 수 없는 환경(일부 네트워크 파일시스템 등)에서는 알리고 잠금 없이 계속한다.
LOCK_WAIT=120
# $1 초까지 기다린다. $2 는 이 셸이 연 fd. 시간이 지나면 75, 잠글 수 없으면 다른 값.
# python 은 stdin 이 디렉토리면 시작하지 않으므로 fd 3 으로 넘긴다.
try_lock() {
    python3 -c '
import fcntl, sys, time
end = time.monotonic() + float(sys.argv[1])
while True:
    try:
        fcntl.flock(3, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        if time.monotonic() >= end:
            sys.exit(75)
        time.sleep(0.1)
' "$1" 3<&"$2" 2>/dev/null
}

lock_records() {
    local dir fd="" rc=0
    dir="$(dirname "$STATE_DIR")"
    [ -d "$dir" ] || return 0    # 기록이 있을 수 없다.
    { exec {fd}<"$dir"; } 2>/dev/null || rc=1
    if [ "$rc" -eq 0 ]; then try_lock 0 "$fd" || rc=$?; fi
    if [ "$rc" -eq 75 ]; then
        warn "다른 install/uninstall/forget 이 끝나기를 기다립니다 / waiting for another install/uninstall/forget"
        rc=0
        try_lock "$LOCK_WAIT" "$fd" || rc=$?
        [ "$rc" -ne 75 ] || die "다른 실행이 끝나지 않아 아무것도 바꾸지 않고 멈춥니다. 그 실행을 끝낸 뒤 다시 실행하세요.
   Another run is still going; nothing was changed. Finish or stop it, then retry."
    fi
    [ "$rc" -eq 0 ] || warn "설치 기록을 잠글 수 없습니다. install/uninstall/forget 을 동시에 실행하지 마세요
   Cannot lock the install record; do not run install/uninstall/forget at the same time: $dir"
}

# 기록이 손상됐으면 읽은 데까지만 RECORDS 에 넣고, 문제의 파일을 BAD_RECORD 에 적고 1.
# 목록은 항상 한 개 이상을 NUL 로 끝맺어 쓰므로, 빈 파일이나 빈 항목, NUL 로 끝나지 않는
# 내용은 모두 쓰다가 끊겼거나 다른 원인으로 잃은 것이다.
BAD_RECORD=""
load_records() {
    local p list="$STATE_DIR/prefixes"
    RECORDS=() BAD_RECORD=""
    if [ -f "$list" ] && [ -r "$list" ]; then
        while IFS= LC_ALL=C read -r -d '' p; do
            if [ -n "$p" ]; then RECORDS+=("$p"); else BAD_RECORD="$list"; fi
        done < "$list"
        if [ -n "$p" ] || [ ${#RECORDS[@]} -eq 0 ]; then BAD_RECORD="$list"; fi
    elif [ -e "$list" ]; then
        BAD_RECORD="$list"
    fi
    p="$(cat "$STATE_DIR/prefix" 2>/dev/null || true)"
    if [ -n "$p" ]; then
        in_list "$p" "${RECORDS[@]}" || RECORDS+=("$p")
    elif [ -e "$STATE_DIR/prefix" ] && [ ! -e "$list" ]; then
        # 이전 버전의 상태에서는 이 파일이 유일한 기록이다.
        BAD_RECORD="$STATE_DIR/prefix"
    fi
    [ -z "$BAD_RECORD" ]
}

# 기록을 고치거나 지우는 명령용. 손상된 기록을 덮어쓰거나 지우면 어디에 설치했는지
# 알 수 없게 되므로, 아무것도 바꾸지 않고 복구 방법을 알린 뒤 끝낸다.
require_records() {
    load_records && return
    local self bad aside p
    self="$(shell_path "$SELF")"
    bad="$(shell_path "$BAD_RECORD")"
    # 전에 옮겨 둔 기록을 덮어쓰지 않는 이름을 고른다.
    aside="$STATE_DIR.$(basename "$BAD_RECORD").broken"
    while [ -e "$aside" ]; do aside="$aside.1"; done
    aside="$(shell_path "$aside")"
    warn "설치 기록을 읽을 수 없거나 손상됐습니다. 아무것도 바꾸지 않았습니다.
   The install record is unreadable or damaged; nothing was changed: $BAD_RECORD"
    {
        if [ ! -r "$BAD_RECORD" ]; then
            echo "   권한 문제라면 아래 명령 뒤에 다시 실행하세요 / if it is a permission problem, run this and retry:"
            echo "     chmod u+r $bad"
            echo "   그래도 안 되면 / if that does not help:"
        elif [ -f "$BAD_RECORD" ] && [ -s "$BAD_RECORD" ]; then
            echo "   남아 있는 내용 (잘린 경로가 있을 수 있음) / what is left (a path may be cut off):"
            tr '\0' '\n' < "$BAD_RECORD" | sed '/^$/d; s/^/     /'
            echo
        fi
        if [ ${#RECORDS[@]} -gt 0 ]; then
            echo "   읽을 수 있는 기록 / readable records:"
            for p in "${RECORDS[@]}"; do echo "     $(shell_path "$p")"; done
        fi
        echo "   1. 손상된 기록을 옮겨 둡니다 / move the damaged record aside:"
        echo "     mv $bad $aside"
        echo "   2. 설치했던 프리픽스마다 실행합니다 / then, for every prefix you installed to:"
        echo "     되돌리기 / revert  : OW_PREFIX=<prefix> $self uninstall"
        echo "     계속 쓰기 / keep it: OW_PREFIX=<prefix> $self install"
        echo "   설치했던 프리픽스에는 보통 이 파일이 있습니다 / prefixes you installed to usually contain:"
        echo "     system.reg.bak-overwatch-nexon-fix"
    } >&2
    exit 1
}

# $1: 마지막으로 설치한 곳, 나머지: 전체 목록
save_records() {
    local last="$1"
    shift
    # 쓰다가 실패해도(디스크 가득 참 등) 기존 기록을 잃지 않도록 다 쓴 뒤에 바꾼다.
    printf '%s\0' "$@" > "$STATE_DIR/prefixes.tmp"
    printf '%s\n' "$last" > "$STATE_DIR/prefix.tmp"
    mv -f "$STATE_DIR/prefixes.tmp" "$STATE_DIR/prefixes"
    mv -f "$STATE_DIR/prefix.tmp" "$STATE_DIR/prefix"
}

record_prefix() {
    local p list=()
    require_records
    for p in "${RECORDS[@]}"; do
        [[ "$p" == "$1" ]] || list+=("$p")
    done
    save_records "$1" "${list[@]}" "$1"
}

# 기록을 주어진 목록(비어 있지 않음)으로 줄인다. 마지막 설치 기록은 목록에 남아 있으면
# 그대로 두고, 없으면 남은 곳 중 가장 나중에 설치한 곳으로 한다.
keep_records() {
    local last
    last="$(cat "$STATE_DIR/prefix" 2>/dev/null || true)"
    in_list "$last" "$@" || last="${*: -1}"
    mkdir -p "$STATE_DIR"
    save_records "$last" "$@"
}

# ── 신뢰 목록 디렉토리 생성 ───────────────────────────────────────────────
host_bundle() {
    local p
    for p in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem \
             /etc/ssl/certs/ca-certificates.crt \
             /etc/pki/tls/certs/ca-bundle.crt \
             /etc/ssl/ca-bundle.pem; do
        [ -r "$p" ] && { echo "$p"; return; }
    done
    die "시스템 CA 번들을 찾지 못했습니다 / no system CA bundle found"
}

build_certdir() {
    local src stamp cur stage old="" rc=0
    src="$(host_bundle)"
    stamp="$CERTDIR/.built-from"
    cur="$(sha256sum "$src" | cut -d' ' -f1)"
    if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$cur" ] \
        && [ -f "$CERTDIR/ca-certificates.crt" ] \
        && [ -f "$CERTDIR/ca-bundle.crt" ] \
        && [ -e "$CERTDIR/244b5494.0" ]; then
        return
    fi

    msg "신뢰 목록 생성 중 / building trust list (source: $src)"
    mkdir -p "$STATE_DIR"
    stage="$(mktemp -d "$STATE_DIR/certs.tmp.XXXXXX")"

    OW_SRC="$src" OW_OUT="$stage" OW_DROP="$SELF_SIGNED_G4" OW_PIN="$PINNED_ROOT" \
    OW_PIN_B64="$ASSURED_ID_ROOT_B64" OW_SENTINEL="$PRESSURE_VESSEL_SENTINEL" \
    OW_SENTINEL_B64="$PRESSURE_VESSEL_SENTINEL_B64" python3 - <<'PY' || rc=$?
import base64, hashlib, os, re, subprocess, tempfile, textwrap
src, out  = os.environ["OW_SRC"], os.environ["OW_OUT"]
drop, pin = os.environ["OW_DROP"], os.environ["OW_PIN"]
sentinel  = os.environ["OW_SENTINEL"]
blocks, cur = [], []
for line in open(src, encoding="utf-8", errors="replace"):
    line = line.rstrip("\r\n")
    if line.startswith("-----BEGIN CERTIFICATE-----"): cur = [line]
    elif line.startswith("-----END CERTIFICATE-----"):
        cur.append(line); blocks.append("\n".join(cur)); cur = []
    elif cur: cur.append(line)

def fingerprint(pem):
    body = "".join(l for l in pem.splitlines() if not l.startswith("-----"))
    return hashlib.sha1(base64.b64decode(body)).hexdigest().upper()

def subject(pem):
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(pem + "\n"); f.flush()
        return subprocess.run(["openssl", "x509", "-in", f.name, "-noout", "-subject"],
                              capture_output=True, text=True).stdout

def emit(pem, i):
    subj = subject(pem)
    label = subj.split("CN=")[-1] if "CN=" in subj else subj.split("O=")[-1]
    name = re.sub(r"[^A-Za-z0-9]+", "_", label.strip())[:60] or ("cert%d" % i)
    open(os.path.join(out, "%s_%d.pem" % (name, i)), "w").write(pem + "\n")

kept, dropped, pinned_seen, sentinel_seen = [], 0, False, False
for i, b in enumerate(blocks):
    fp = fingerprint(b)
    if fp == drop:
        dropped += 1; continue
    if fp == pin:
        pinned_seen = True
    if fp == sentinel:
        sentinel_seen = True
    emit(b, i); kept.append(b)

if dropped == 0:
    raise SystemExit("자체서명 DigiCert Trusted Root G4 를 시스템 CA 번들에서 찾지 "
                     "못했습니다. 배포판이 이미 제외했거나 구성이 다를 수 있습니다.\n"
                     "Self-signed DigiCert Trusted Root G4 not found in the system "
                     "CA bundle.")

def add_embedded(b64_env, thumb, i, label):
    b64 = "".join(os.environ[b64_env].split())
    der = base64.b64decode(b64)
    if hashlib.sha1(der).hexdigest().upper() != thumb:
        raise SystemExit("%s 지문 불일치 — 스크립트가 손상되었습니다 / "
                         "%s fingerprint mismatch" % (label, label))
    pem = ("-----BEGIN CERTIFICATE-----\n"
           + "\n".join(textwrap.wrap(b64, 64))
           + "\n-----END CERTIFICATE-----")
    emit(pem, i); kept.append(pem)

# 게임이 핀해 둔 루트가 배포판 번들에서 빠져 있으면 체인이 올라갈 곳이 없다.
# 이 경우에만 내장 사본을 신뢰 목록에 되돌려 넣는다 (래퍼 네임스페이스 안에서만 유효).
if not pinned_seen:
    add_embedded("OW_PIN_B64", pin, len(blocks), "내장 핀 루트/embedded pinned root")
    print("  ! 배포판 번들에 DigiCert Assured ID Root CA 가 없어 내장 사본을 추가했습니다")
    print("    added the embedded DigiCert Assured ID Root CA (missing from this distro)")

# pressure-vessel 이 PRESSURE_VESSEL_IMPORT_CA_CERTS=1일 때 호스트 임포트 여부를
# 결정하려고 하드코딩된 파일 이름(c_rehash 해시 244b5494.0)의 존재를 확인한다. 이
# 루트가 없으면 임포트를 통째로 건너뛰고 컨테이너 자체 번들(자체서명 G4 포함)로
# 조용히 대체돼, 신뢰 목록을 아무리 잘 만들어도 pressure-vessel 안에서는 무효가 된다.
if not sentinel_seen:
    add_embedded("OW_SENTINEL_B64", sentinel, len(blocks) + 1,
                 "pressure-vessel 확인용 루트/pressure-vessel sentinel root")
    print("  ! 배포판 번들에 DigiCert High Assurance EV Root CA 가 없어 내장 사본을 "
         "추가했습니다 (pressure-vessel 호스트 인증서 임포트에 필요)")
    print("    added the embedded DigiCert High Assurance EV Root CA (missing from "
         "this distro; pressure-vessel needs it present to import host certs at all)")

bundle = "\n".join(kept) + "\n"
for n in ("ca-certificates.crt", "ca-bundle.crt"):
    open(os.path.join(out, n), "w").write(bundle)
print("  인증서 %d개 유지, 1개 제외 / kept %d, removed 1" % (len(kept), len(kept)))
PY

    if [ "$rc" -eq 0 ]; then
        # pressure-vessel 은 c_rehash 레이아웃을 요구한다
        if ! openssl rehash "$stage" >/dev/null 2>&1 && ! c_rehash "$stage" >/dev/null 2>&1; then
            rm -rf "$stage"
            die "openssl rehash 실패 / openssl rehash failed"
        fi
        printf '%s\n' "$cur" > "$stage/.built-from" || rc=$?
    fi

    if [ "$rc" -ne 0 ]; then
        rm -rf "$stage"
        return "$rc"
    fi

    if [ -e "$CERTDIR" ]; then
        old="$(mktemp -u "$STATE_DIR/certs.old.XXXXXX")"
        mv "$CERTDIR" "$old"
    fi
    if mv "$stage" "$CERTDIR"; then
        if [ -n "$old" ]; then rm -rf "$old"; fi
    else
        if [ -n "$old" ]; then mv "$old" "$CERTDIR" 2>/dev/null || true; fi
        rm -rf "$stage"
        die "신뢰 목록 교체 실패 / failed to install trust list"
    fi
}

# ── 프리픽스에 교차서명 인증서 설치 ───────────────────────────────────────
# system.reg 의 인증서 저장소 항목에서 Blob 을 꺼내 실제 인증서의 SHA-1 또는 PEM 을
# 출력한다. 키 이름만 grep 하면 Blob 이 깨져 있어도 "설치됨"으로 보이기 때문에 값까지
# 확인한다.
#   $1 프리픽스   $2 저장소 (CA | Root | Disallowed)   $3 지문   $4 모드 (sha1 | pem)
#   $5 레지스트리 파일 이름 (기본 system.reg)
_reg_cert_extract() {
    OW_REG="$1/${5:-system.reg}" OW_STORE="$2" OW_THUMB="$3" OW_MODE="$4" python3 - <<'PY' 2>/dev/null || true
import base64, hashlib, os, struct, textwrap
reg = os.environ["OW_REG"]
head = ("[Software\\\\Microsoft\\\\SystemCertificates\\\\%s\\\\Certificates\\\\%s]" % (
       os.environ["OW_STORE"], os.environ["OW_THUMB"])).lower()
mode = os.environ["OW_MODE"]

last_hex = None
hexs, inside, collecting = [], False, False
for raw in open(reg, encoding="utf-8", errors="replace"):
    line = raw.rstrip("\r\n")
    if line.startswith("["):
        if inside and hexs:
            last_hex = "".join(hexs)
        hexs, collecting = [], False
        inside = line.lower().startswith(head)
        continue
    if not inside:
        continue
    if line.lower().startswith('"blob"=hex:'):
        collecting = True; line = line[len('"blob"=hex:'):]
    elif not collecting:
        continue
    more = line.endswith("\\")
    hexs.append(line[:-1] if more else line)
    collecting = more
    if not more:
        last_hex = "".join(hexs)
        hexs = []

if inside and hexs:
    last_hex = "".join(hexs)
if not last_hex:
    raise SystemExit(0)

blob = bytes.fromhex(last_hex.replace(",", "").strip())
off = 0
while off + 12 <= len(blob):
    prop, _enc, length = struct.unpack_from("<III", blob, off)
    if off + 12 + length > len(blob):
        break
    val = blob[off + 12:off + 12 + length]
    if prop == 32:                                  # CERT_CERT_PROP_ID = DER 본문
        if mode == "sha1":
            print(hashlib.sha1(val).hexdigest().upper())
        elif mode == "pem":
            b64 = base64.b64encode(val).decode("ascii")
            print("-----BEGIN CERTIFICATE-----")
            print("\n".join(textwrap.wrap(b64, 64)))
            print("-----END CERTIFICATE-----")
        break
    off += 12 + length
PY
}

reg_cert_sha1() {
    _reg_cert_extract "$1" "$2" "$3" sha1
}

reg_cert_pem() {
    _reg_cert_extract "$1" "$2" "$3" pem
}

cert_installed() {
    [ "$(reg_cert_sha1 "$1" CA "$CROSS_G4")" = "$CROSS_G4" ]
}

# 자체서명 G4 가 프리픽스의 Root 저장소에 남아 있으면, 신뢰 목록을 아무리 바꿔도
# 체인이 거기서 끝난다. Wine 은 자기가 임포트한 것으로 표시된 인증서만 정리하므로
# (rootstore.c: "key is not imported, not deleting") 직접 지운다.
self_signed_root_present() {
    [ "$(reg_cert_sha1 "$1" Root "$SELF_SIGNED_G4")" = "$SELF_SIGNED_G4" ]
}

purge_self_signed_root() {
    local pfx="$1"
    self_signed_root_present "$pfx" || return 0
    msg "프리픽스 Root 에서 자체서명 G4 제거 / removing self-signed G4 from the prefix Root store"
    OW_REG="$pfx/system.reg" OW_THUMB="$SELF_SIGNED_G4" python3 - <<'PY'
import os, shutil, tempfile
reg  = os.environ["OW_REG"]
head = ("[Software\\\\Microsoft\\\\SystemCertificates\\\\Root\\\\Certificates\\\\%s]" % (
       os.environ["OW_THUMB"])).lower()
out, skipping = [], False
with open(reg, encoding="utf-8", errors="replace") as f:
    for line in f:
        if line.startswith("["):
            skipping = line.rstrip("\r\n").lower().startswith(head)
        if not skipping:
            out.append(line)
fd, tmp = tempfile.mkstemp(prefix=".system.reg.tmp-", dir=os.path.dirname(reg) or ".")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    shutil.copymode(reg, tmp)
    os.replace(tmp, reg)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

# 교차서명 인증서 항목이 있는지. 값이 깨졌어도 우리가 바꾼 흔적으로 본다.
cross_entry_present() {
    LC_ALL=C grep -aqiF "[Software\\\\Microsoft\\\\SystemCertificates\\\\CA\\\\Certificates\\\\$CROSS_G4]" \
        "$1/system.reg" 2>/dev/null
}

# 백업이 손상됐으면 0: 비었거나, 쓰다가 끊긴 것이 확실하거나, 자체서명 G4 항목이 깨졌을 때.
# 온전한 G4 가 들어 있으면 되돌릴 수 있으므로 손상으로 보지 않는다.
# - Wine 은 hex 를 두 자리, dword 를 여덟 자리로 쓰고 항상 줄바꿈으로 끝맺으며 NUL 을 쓰지
#   않는다 (server/registry.c: dump_value). 다른 도구나 사람은 `dword:1` 처럼 쓸 수 있고
#   끝의 줄바꿈만 빠뜨릴 수도 있으므로, 줄바꿈 없는 마지막 줄이 덜 쓰인 경우만 본다.
# - Wine 은 지문이 키 이름과 다른 인증서를 무시한다 (crypt32/regstore.c). 그런 G4 항목은
#   정상적으로 있을 수 없고, 되돌려도 쓸모가 없다.
# - 값이 완성된 자리에서 잘린 파일은 정상 파일과 구별할 수 없어 그대로 믿는다.
backup_damaged() {
    local bak="$1/system.reg.bak-overwatch-nexon-fix"
    [ -f "$bak" ] || return 1
    [ -s "$bak" ] || return 0
    OW_BAK="$bak" OW_THUMB="$SELF_SIGNED_G4" python3 - <<'PY' 2>/dev/null || return 1
import os, re
with open(os.environ["OW_BAK"], "rb") as f:
    data = f.read()
last = data[data.rfind(b"\n") + 1:]
string = rb'"(?:[^"\\]|\\.)*'                 # 닫히지 않은 문자열
half = rb"(?:[0-9a-fA-F]{2},)*(?:[0-9a-fA-F]|(?<=,)\\?)"  # 쉼표나 바이트 반쪽에서 끊긴 hex
name = rb"(?:@|" + string + rb'")'
root = ("[Software\\\\Microsoft\\\\SystemCertificates\\\\Root\\\\Certificates\\\\%s]"
        % os.environ["OW_THUMB"]).lower().encode()
check = (
    b"\n" + root in data.lower()                                          # 아래에서 지문을 본다
    or data.endswith(b"\0" * 4)                                           # NUL 로 채워진 끝
    or re.search(rb",\\\r?\n *\Z", data[-64:])                               # 이어질 줄이 없음
    or (last and last == data and b"WINE REGISTRY Version ".startswith(last))
    or re.fullmatch(rb"\[(?:[^\]\\]|\\.)*\\?", last)                       # [키
    or re.fullmatch(string + rb"\\?", last)                                # "이름
    or re.fullmatch(string + rb'"=?', last)                                # "이름"=
    or re.fullmatch(name + rb"=(?:[a-z]+|(?:str|hex)\([0-9a-f]*\)?|str\([0-9a-f]+\):|dword:)", last)
    or re.fullmatch(name + rb"=(?:str\([0-9a-f]+\):)?" + string + rb"\\?", last)
    or re.fullmatch(name + rb"=dword:[0-9a-fA-F]{1,7}", last)
    or re.fullmatch(name + rb"=hex(?:\([0-9a-f]+\))?:" + half, last)
    or re.fullmatch(rb"  " + half, last)                            # hex 이어지는 줄
)
raise SystemExit(0 if check else 1)
PY
    [ "$(_reg_cert_extract "$1" Root "$SELF_SIGNED_G4" sha1 "${bak##*/}")" != "$SELF_SIGNED_G4" ]
}

# 새 백업으로 바꾸기 전에 손상된 백업의 사본을 남긴다. 쓸 내용이 있을 수 있다. 바꾸기 전에
# 멈춰도 백업이 사라지지 않도록 옮기지 않고, 전에 남긴 것이나 사용자의 파일은 덮어쓰지 않는다.
keep_damaged_backup() {
    local bak="$1" dst="$1.damaged" n=0
    [ -s "$bak" ] || return 0
    while [ -e "$dst" ] || [ -L "$dst" ]; do n=$((n + 1)); dst="$bak.damaged.$n"; done
    if ! ln -T "$bak" "$dst" 2>/dev/null; then
        # 하드 링크가 안 되면 복사한다. noclobber 로 빈 이름을 먼저 차지한다.
        if ! (umask 077; set -C; : > "$dst") 2>/dev/null; then
            dst=""
        elif ! cp -T "$bak" "$dst" 2>/dev/null; then
            rm -f "$dst"
            dst=""
        fi
    fi
    if [ -n "$dst" ]; then
        echo "     손상된 이전 백업을 남겨 둠 / kept the damaged backup: $dst"
    else
        warn "손상된 이전 백업의 사본을 남기지 못하고 새 백업으로 바꿉니다
   Could not keep a copy of the damaged backup; replacing it with a new one: $bak"
    fi
}

# system.reg 백업이 없으면 만든다. 실패하면 1 이고, 불완전한 백업을 남기지 않는다.
# 동시에 실행돼도 먼저 만든 백업을 덮어쓰지 않는다. 늦은 쪽은 이미 바뀐 레지스트리를
# 복사했을 수 있다.
# $2 는 이번 install 전에도 기록에 있던 프리픽스면 비어 있지 않다.
backup_registry() {
    local bak="$1/system.reg.bak-overwatch-nexon-fix" tmp damaged=0
    if [ -f "$bak" ]; then
        backup_damaged "$1" || return 0
        damaged=1
        # 손상된 백업은 원래 상태를 알 수 있을 때만 새로 만든다: 자체서명 G4 가 아직 있거나,
        # 바꾼 적이 없는 경우. 기록이 있으면 G4 를 되돌리지 못한 uninstall 뒤일 수 있다.
        if ! self_signed_root_present "$1" \
            && { [ -n "${2:-}" ] || cross_entry_present "$1"; }; then return 0; fi
    fi
    tmp="$bak.tmp.$$"
    if cp "$1/system.reg" "$tmp"; then
        if [ "$damaged" -eq 1 ]; then
            # 남아 있는 교차서명 인증서는 되돌릴 때 지울 대상이다.
            if revert_cert_entries "$1" "$tmp"; then
                keep_damaged_backup "$bak"
                mv -T "$tmp" "$bak" && return 0
            fi
        # ln 은 이미 있는 이름을 덮어쓰지 않는다.
        elif ln -T "$tmp" "$bak" 2>/dev/null || [ -f "$bak" ]; then
            rm -f "$tmp"
            return 0
        # 하드 링크가 안 되는 파일시스템, 끊어진 링크
        else
            mv -T "$tmp" "$bak" && return 0
        fi
    fi
    rm -f "$tmp"
    return 1
}

# 강제 종료된 backup_registry 가 남긴 임시 파일을 지운다. 샌드박스 안의 다른 실행은 PID 가
# 보이지 않을 수 있어, 하루 넘게 그대로인 것만 지운다. 온전한 백업이 없으면 남겨 둔다.
remove_stale_backup_tmp() {
    local bak="$1/system.reg.bak-overwatch-nexon-fix" f pid
    [ -f "$bak" ] && ! backup_damaged "$1" || return 0
    for f in "$bak".tmp.*; do
        pid="${f##*.tmp.}"
        [[ "$pid" =~ ^[0-9]+$ ]] && [ ! -e "/proc/$pid" ] || continue
        if [ -n "$(find "$f" -maxdepth 0 -type f -mmin +1440 2>/dev/null)" ]; then
            rm -f "$f" || true
        fi
    done
}

warn_damaged_backup() {
    warn "기존 백업이 비어 있거나 손상돼 자체서명 G4 의 원래 상태를 알 수 없습니다. uninstall 은 교차서명 인증서만 지울 수 있습니다. 온전한 사본이 있으면 이 파일을 바꿔 두세요
   The existing backup is empty or damaged, so uninstall cannot restore the self-signed G4. Replace it if you have a good copy: $1/system.reg.bak-overwatch-nexon-fix"
}

# 프리픽스에 필요한 두 가지를 한꺼번에 맞춘다: 교차서명 인증서 설치 + 자체서명 G4 제거.
# $2 는 backup_registry 참고. $3 은 백업한 뒤 레지스트리를 바꾸기 전에 부를 함수다. 그 전에
# 막힌 install 은 기록하지 않아야, 기록이 있으면 바꾼 적이 있다고 볼 수 있다.
prepare_prefix() {
    local pfx="$1"
    local reg="$pfx/system.reg" need_cert=0 need_purge=0
    if ! cert_installed "$pfx"; then need_cert=1; fi
    if self_signed_root_present "$pfx"; then need_purge=1; fi

    if [ "$need_cert" -eq 0 ] && [ "$need_purge" -eq 0 ]; then
        msg "프리픽스는 이미 준비돼 있습니다 / prefix already prepared"
        if backup_damaged "$pfx"; then warn_damaged_backup "$pfx"; fi
        remove_stale_backup_tmp "$pfx"
        "${3:-:}" "$pfx"
        return
    fi
    if pgrep -x wineserver >/dev/null 2>&1; then
        die "wineserver 가 실행 중입니다 / wineserver is running.
   게임·런처·Steam 을 완전히 종료한 뒤 다시 실행하세요.
   강제 종료: pkill -x wineserver"
    fi

    backup_registry "$pfx" "${2:-}" \
        || die "백업하지 못해 레지스트리를 바꾸지 않고 멈춥니다. 쓰기 권한과 디스크 공간을 확인하세요.
   Backup failed; the registry was not changed. Check permissions and disk space: $pfx"
    if backup_damaged "$pfx"; then
        warn_damaged_backup "$pfx"
    else
        echo "     백업 / backup: $reg.bak-overwatch-nexon-fix"
    fi
    remove_stale_backup_tmp "$pfx"
    "${3:-:}" "$pfx"
    if [ "$need_cert" -eq 1 ]; then install_cert "$pfx"; fi
    purge_self_signed_root "$pfx"
}

install_cert() {
    local pfx="$1"
    local reg="$pfx/system.reg"
    msg "교차서명 인증서 설치 / installing cross-certificate"

    OW_REG="$reg" OW_B64="$CROSS_G4_B64" OW_THUMB="$CROSS_G4" python3 - <<'PY'
import base64, hashlib, os, shutil, struct, tempfile, time
reg, thumb = os.environ["OW_REG"], os.environ["OW_THUMB"]
der = base64.b64decode("".join(os.environ["OW_B64"].split()))
sha1 = hashlib.sha1(der).digest()
if sha1.hex().upper() != thumb:
    raise SystemExit("내장 인증서 지문 불일치 — 스크립트가 손상되었습니다 / "
                     "embedded certificate fingerprint mismatch")

# Wine 이 저장하는 직렬화 형식: (프로퍼티ID, 인코딩, 길이) + 값
blob  = struct.pack("<III", 3, 1, len(sha1)) + sha1        # CERT_SHA1_HASH_PROP_ID
blob += struct.pack("<III", 32, 1, len(der)) + der         # CERT_CERT_PROP_ID

hexs = ["%02x" % b for b in blob]
lines, cur = [], '"Blob"=hex:'
for i, h in enumerate(hexs):
    piece = h + ("," if i < len(hexs) - 1 else "")
    if len(cur) + len(piece) > 76:
        lines.append(cur + "\\"); cur = "  "
    cur += piece
lines.append(cur)

now = int(time.time())
ft = (now + 11644473600) * 10000000
key = "Software\\\\Microsoft\\\\SystemCertificates\\\\CA\\\\Certificates\\\\" + thumb
head = ("[%s]" % key).lower()

out, skipping = [], False
with open(reg, encoding="utf-8", errors="replace") as f:
    for line in f:
        if line.startswith("["):
            skipping = line.rstrip("\r\n").lower().startswith(head)
        if not skipping:
            out.append(line)

if out and not out[-1].endswith("\n"):
    out.append("\n")
out.append("\n[%s] %d\n#time=%x\n%s\n" % (key, now, ft, "\n".join(lines)))

fd, tmp = tempfile.mkstemp(prefix=".system.reg.tmp-", dir=os.path.dirname(reg) or ".")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    shutil.copymode(reg, tmp)
    os.replace(tmp, reg)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print("     등록 완료 / installed: %s" % thumb)
PY
}

# 백업 파일 전체를 되돌리면 설치 이후 게임·런처가 쓴 레지스트리가 모두 사라진다.
# 우리가 건드린 두 항목(교차서명 인증서, 자체서명 G4 Root)만 백업 시점 상태로 맞춘다.
# 백업이 손상됐으면 빈 것으로 본다. 잘린 항목을 레지스트리에 옮기면 안 된다.
# $2 는 고칠 파일 (기본 $1/system.reg)
revert_cert_entries() {
    local bak="$1/system.reg.bak-overwatch-nexon-fix"
    if backup_damaged "$1"; then bak=/dev/null; fi
    OW_REG="${2:-$1/system.reg}" OW_BAK="$bak" \
    OW_CROSS="$CROSS_G4" OW_SELF="$SELF_SIGNED_G4" python3 - <<'PY'
import os, shutil, tempfile
reg, bak = os.environ["OW_REG"], os.environ["OW_BAK"]

def head(store, thumb):
    return ("[Software\\\\Microsoft\\\\SystemCertificates\\\\%s\\\\Certificates\\\\%s]"
            % (store, thumb)).lower()

cross = head("CA", os.environ["OW_CROSS"])
root = head("Root", os.environ["OW_SELF"])

def split(path, heads):
    # 대상 섹션과 나머지를 나눈다. 다른 바이트는 그대로 보존한다.
    rest, found, cur = [], {}, None
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        for line in f:
            if line.startswith("["):
                low = line.lower()
                cur = next((h for h in heads if low.startswith(h)), None)
            (rest if cur is None else found.setdefault(cur, [])).append(line)
    return rest, found

saved = split(bak, (cross, root))[1]
# Root 항목은 백업에 있을 때만 되살린다 (없었다면 지금 상태를 건드리지 않는다).
heads = (cross, root) if root in saved else (cross,)
out = split(reg, heads)[0]
for h in heads:
    if h in saved:
        if out and not out[-1].endswith("\n"):
            out.append("\n")
        if out and out[-1].strip():
            out.append("\n")
        out.extend(l for l in saved[h] if "\0" not in l)    # 백업 끝에 채워진 NUL

fd, tmp = tempfile.mkstemp(prefix=".system.reg.tmp-", dir=os.path.dirname(reg) or ".")
try:
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.writelines(out)
    shutil.copymode(reg, tmp)
    os.replace(tmp, reg)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

# 안내 문구의 실행 명령은 셸(Steam 실행 옵션, Lutris, 터미널)에 그대로 붙여 넣는다.
# 경로에 공백이나 셸 특수문자가 있으면 따옴표로 감싼다.
shell_path() {
    local LC_ALL=C
    local special='[][[:space:]"'\''\\$`&;|<>()*?#!{}]' q="'\\''"
    if [[ "$1" =~ $special ]]; then
        printf "'%s'" "${1//\'/$q}"
    else
        printf '%s' "$1"
    fi
}

# ── 서브커맨드 ────────────────────────────────────────────────────────────
cmd_install() {
    check_deps
    local pfx recorded=""; pfx="$(resolve_prefix)"
    msg "프리픽스 / prefix: $pfx"
    mkdir -p "$(dirname "$STATE_DIR")"
    lock_records
    mkdir -p "$STATE_DIR"
    require_records
    if find_record "$pfx"; then recorded=1; fi
    prepare_prefix "$pfx" "$recorded" record_prefix
    build_certdir
    local self_cmd; self_cmd="$(shell_path "$SELF")"
    cat <<EOF

$(msg "설치 완료 / installed.")

  이제 게임을 아래 명령으로 감싸서 실행해야 합니다.
  Now the game has to be launched through this wrapper:

      $self_cmd run <원래 실행 명령>

  런처별 설정 방법:

   · Steam (비스팀 게임 추가)
       배틀넷 바로가기 → 속성 → 실행 옵션:
         $self_cmd run %command%

   · Lutris
       게임 우클릭 → Configure → System options → Command prefix:
         $self_cmd run

   · Heroic
       게임 Settings → Advanced → Wrapper command 에 추가:
         $SELF run

   · Bottles (래퍼 필드가 없으므로 터미널에서 실행)
         $self_cmd run bottles-cli run -b "보틀이름" -p "Battle.net"

   · 순정 wine / 직접 실행
         $self_cmd run wine "C:\\\\...\\\\Battle.net Launcher.exe"

  자세한 설명과 문제 해결은 README 를 보세요.
  See the README for details and troubleshooting.

EOF
}

cmd_status() {
    check_deps
    local pfx
    pfx="$(target_prefix)"

    echo "프리픽스 / prefix        : $pfx"
    if cert_installed "$pfx"; then
        echo "교차서명 인증서 / cert   : 설치됨 installed ✓"
    else
        echo "교차서명 인증서 / cert   : 없음 missing ✗   →  $(shell_path "$SELF") install"
    fi
    if [ -f "$CERTDIR/ca-certificates.crt" ]; then
        if bundle_has "$CERTDIR/ca-certificates.crt" "$SELF_SIGNED_G4"; then
            echo "신뢰 목록 / trust list   : 자체서명 G4 남아 있음 ✗"
        else
            echo "신뢰 목록 / trust list   : 정상 ok ✓ ($(ls "$CERTDIR" | wc -l) files)"
        fi
    else
        echo "신뢰 목록 / trust list   : 없음 missing ✗   →  $(shell_path "$SELF") install"
    fi
    echo
    echo "실행 래퍼 / launch wrapper:"
    echo "  $(shell_path "$SELF") run <command>"
    echo
    echo "자세한 진단 / full diagnostics:"
    echo "  $(shell_path "$SELF") doctor"
}

# Wine 이 호스트 인증서를 찾는 경로들 (dlls/crypt32/unixlib.c: CRYPT_knownLocations).
# 앞에서부터 훑다가 인증서가 나온 첫 위치에서 멈추므로 /etc/ssl/certs 를 덮으면 보통
# 충분하다. 다만 /etc/ssl/certs 가 없는 배포판에서는 뒤쪽 경로가 쓰이므로 함께 덮는다.
EXTRA_BUNDLE_PATHS=(
    /etc/pki/tls/certs/ca-bundle.crt
    /usr/share/ca-certificates/ca-bundle.crt
    /etc/ssl/cert.pem
)

# 위 목록 중 실제로 바인드할 것만 골라 전역 배열 BINDS 에 넣는다.
# 심볼릭 링크에는 바인드하지 않는다 — bwrap 이 마운트 지점을 만들지 못하고 실패한다
# (예: Fedora 의 /etc/ssl/cert.pem → /etc/pki/ca-trust/.../tls-ca-bundle.pem).
# 어차피 링크 대상이 대부분 같은 번들이라 잃는 것도 없다.
build_binds() {
    BINDS=(--bind "$CERTDIR" /etc/ssl/certs)
    local p
    for p in "${EXTRA_BUNDLE_PATHS[@]}"; do
        if [ -f "$p" ] && [ ! -L "$p" ]; then
            BINDS+=(--bind "$CERTDIR/ca-certificates.crt" "$p")
        fi
    done
}

# 래퍼 밖에서 이미 떠 있는 세션에는 신뢰 목록 교체가 적용되지 않는다. 런처의 "실행"이
# 기존 배틀넷 인스턴스로 넘어가면 게임도 네임스페이스 밖에서 뜨는데, 런처 로그에는
# 래퍼가 정상적으로 보이기 때문에 이 상태를 알아채기가 어렵다.
live_sessions() {
    local found=""
    if pgrep -x wineserver    >/dev/null 2>&1; then found="$found wineserver"; fi
    # Wine 프로세스의 명령줄은 윈도우 경로(Z:\…, C:/…)로 시작한다. 경로만으로 찾으면
    # 이 스크립트 자신과 Steam/Proton 래퍼의 인자("…/Battle.net Launcher.exe")까지 걸려
    # 항상 "이미 실행 중"이 되고, run 의 매 실행 Root 정리도 늘 건너뛰게 된다.
    if pgrep -f '^[A-Za-z]:[\\/].*Battle\.net' >/dev/null 2>&1; then found="$found Battle.net"; fi
    if pgrep -f '^[A-Za-z]:[\\/].*Agent\.exe'  >/dev/null 2>&1; then found="$found Agent.exe"; fi
    printf '%s' "${found# }"
}

warn_live_sessions() {
    local found; found="$(live_sessions)"
    [ -n "$found" ] || return 0
    warn "이미 실행 중인 프로세스가 있습니다 / already running: $found
   래퍼 밖에서 시작된 세션에는 이 픽스가 적용되지 않습니다. 런처가 실행을 기존
   배틀넷 인스턴스로 넘기면 게임도 그쪽에서 뜹니다. 전부 종료한 뒤 다시 시도하세요:
   Sessions started outside the wrapper do not get the fix. Close everything first:
     pkill -f Battle.net; pkill -x wineserver"
}

# ── 진단 ──────────────────────────────────────────────────────────────────
DOCTOR_FAIL=0
d_ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$*"; }
d_bad()  { printf '  \033[1;31m✗\033[0m %s\n' "$*"; DOCTOR_FAIL=$((DOCTOR_FAIL + 1)); }
d_warn() { printf '  \033[1;33m!\033[0m %s\n' "$*"; }
d_info() { printf '      %s\n' "$*"; }
d_head() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# PEM 번들 안에 해당 지문의 인증서가 있는지
bundle_has() {
    OW_SRC="$1" OW_FP="$2" python3 - <<'PY'
import base64, hashlib, os, re, sys
data = open(os.environ["OW_SRC"], encoding="utf-8", errors="replace").read()
want = os.environ["OW_FP"]
for b in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S):
    if hashlib.sha1(base64.b64decode("".join(b.split()))).hexdigest().upper() == want:
        sys.exit(0)
sys.exit(1)
PY
}

write_cross_pem() {
    { echo "-----BEGIN CERTIFICATE-----"
      printf '%s\n' "$CROSS_G4_B64"
      echo "-----END CERTIFICATE-----"
    } > "$1"
}

# PEM 번들에서 특정 지문의 인증서 PEM 을 꺼낸다.
bundle_extract() {
    OW_SRC="$1" OW_FP="$2" python3 - <<'PY'
import base64, hashlib, os, re, sys
data = open(os.environ["OW_SRC"], encoding="utf-8", errors="replace").read()
want = os.environ["OW_FP"]
for m in re.finditer(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S):
    if hashlib.sha1(base64.b64decode("".join(m.group(1).split()))).hexdigest().upper() == want:
        print(m.group(0))
        sys.exit(0)
sys.exit(1)
PY
}

# 위의 CROSS_G4 단독 검증은 "우리가 설치한 인증서 자체가 유효하다"만 보여준다.
# 실제로 확인해야 하는 건 게임의 gamescale64.dll에 박힌 서명(리프+중간 인증서)이
# 프리픽스 CA 저장소의 교차서명 G4와 우리가 만든 신뢰 목록을 거쳐 핀 루트까지
# 실제로 검증되는가이다 — 자체서명 G4로 3단계에서 끝나도 두 G4는 Subject Key ID까지
# 같아서 이름만으로는 로그에서 구분되지 않기 때문에(docs/ANALYSIS.md §6), 실제 파일
# 기준으로 직접 검증해야 확정적인 답이 나온다.
check_dll_chain() {
    local dll="$1" pfx="${2:-}" tmp count rc verify_out cross_pem
    tmp="$(mktemp -d)"

    if count="$(OW_DLL="$dll" OW_LEAF="$tmp/leaf.pem" OW_MID="$tmp/mid.pem" OW_INFO="$tmp/info" \
        python3 - 2>"$tmp/err" <<'PY'
import os, re, struct, subprocess, sys, tempfile

dll, leaf_path, mid_path, info_path = (os.environ[k] for k in
    ("OW_DLL", "OW_LEAF", "OW_MID", "OW_INFO"))

data = open(dll, "rb").read()
if len(data) < 0x40 or data[:2] != b"MZ":
    sys.exit("PE 파일이 아닙니다 / not a PE file")
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
if e_lfanew + 26 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
    sys.exit("PE 헤더를 찾지 못했습니다 / bad PE header")
magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
if magic == 0x10b:      # PE32
    dd_off = e_lfanew + 24 + 96
elif magic == 0x20b:    # PE32+
    dd_off = e_lfanew + 24 + 112
else:
    sys.exit("알 수 없는 옵셔널 헤더 / unknown optional header magic")
if dd_off + 40 > len(data):
    sys.exit("PE 데이터 디렉터리가 손상되었습니다 / truncated PE data directories")
# IMAGE_DIRECTORY_ENTRY_SECURITY (인덱스 4) — 이 항목의 VirtualAddress는 예외적으로
# RVA가 아니라 파일 오프셋이다.
sec_off, sec_size = struct.unpack_from("<II", data, dd_off + 4 * 8)
if sec_off == 0 or sec_size < 8 or sec_off + 8 > len(data):
    sys.exit("서명이 없는 파일입니다 / file has no embedded signature")
length, _revision, _cert_type = struct.unpack_from("<IHH", data, sec_off)
if length < 8 or sec_off + length > len(data):
    sys.exit("서명 테이블이 손상되었습니다 / malformed signature table")
pkcs7 = data[sec_off + 8: sec_off + length]

p7 = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                    input=pkcs7, capture_output=True)
certs_pem = p7.stdout.decode("utf-8", errors="replace")
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", certs_pem, re.S)
if not blocks:
    sys.exit("내장 인증서를 찾지 못했습니다 / no embedded certificates found")

leaves, mids, info = [], [], []
for b in blocks:
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(b + "\n"); f.flush()
        text = subprocess.run(["openssl", "x509", "-in", f.name, "-noout", "-text"],
                              capture_output=True, text=True).stdout
        subj = subprocess.run(["openssl", "x509", "-in", f.name, "-noout", "-subject"],
                              capture_output=True, text=True).stdout.strip()
    is_ca = "CA:TRUE" in text
    if is_ca:
        mids.append(b)
        info.append("CA    %s" % subj)
    else:
        has_cs = "Code Signing" in text
        has_ts = "Time Stamping" in text
        leaves.append((has_cs, has_ts, b))
        kind = "ts  " if (has_ts and not has_cs) else "leaf"
        info.append("%s  %s" % (kind, subj))

# Authenticode PKCS#7 에는 타임스탬프 응답자 리프가 함께 들어 있을 수 있다.
# OpenSSL verify 는 파일의 첫 인증서만 검증하므로 코드서명 리프를 우선 선택한다.
chosen_leaf = None
for has_cs, has_ts, b in leaves:
    if has_cs:
        chosen_leaf = b; break
if chosen_leaf is None:
    for has_cs, has_ts, b in leaves:
        if not has_ts:
            chosen_leaf = b; break
if chosen_leaf is None and leaves:
    chosen_leaf = leaves[0][2]

with open(leaf_path, "w") as leaf_f:
    if chosen_leaf:
        leaf_f.write(chosen_leaf + "\n")
with open(mid_path, "w") as mid_f:
    for b in mids:
        mid_f.write(b + "\n")
open(info_path, "w").write("\n".join(info) + "\n")
print(len(blocks))
PY
    )"; then rc=0; else rc=$?; fi

    if [ "$rc" -ne 0 ] || [ -z "$count" ]; then
        d_bad "실제 서명을 확인하지 못했습니다 / could not inspect the embedded signature"
        d_info "$(tail -1 "$tmp/err" 2>/dev/null)"
        rm -rf "$tmp"; return
    fi

    d_ok "gamescale64.dll 내장 인증서 $count 개 확인 / found $count embedded certificate(s)"
    [ -f "$tmp/info" ] && while IFS= read -r line; do d_info "$line"; done < "$tmp/info"

    if [ ! -s "$tmp/leaf.pem" ]; then
        d_bad "리프 인증서를 찾지 못했습니다 (전부 CA로 표시됨) / no leaf certificate found"
        rm -rf "$tmp"; return
    fi

    # Wine 은 DLL 내장 중간 인증서뿐 아니라 프리픽스 CA 저장소의 교차서명 G4 도 함께
    # 써서 체인을 구성한다. 프리픽스에 실제로 설치돼 있을 때만 중간 인증서에 보탠다.
    if [ -n "$pfx" ]; then
        cross_pem="$(reg_cert_pem "$pfx" CA "$CROSS_G4")"
        if [ -n "$cross_pem" ]; then
            printf '%s\n' "$cross_pem" >> "$tmp/mid.pem"
        fi
    fi

    local untrusted_args=()
    if [ -s "$tmp/mid.pem" ]; then untrusted_args=(-untrusted "$tmp/mid.pem"); fi
    local args=(-CAfile "$CERTDIR/ca-certificates.crt" "${untrusted_args[@]}")
    if openssl verify -help 2>&1 | grep -q -- '-show_chain'; then args+=(-show_chain); fi
    if verify_out="$(openssl verify "${args[@]}" "$tmp/leaf.pem" 2>&1)"; then rc=0; else rc=$?; fi

    if [ "$rc" -eq 0 ]; then
        # 신뢰 목록 통과만으로는 자체서명 G4(3단계)나 다른 루트에서 멈춘 경우를 거를 수
        # 없다. 자체서명 G4가 제외돼 있고 실제로 핀 루트까지 닿는지 함께 확인한다.
        local pinned_ok=0
        if ! bundle_has "$CERTDIR/ca-certificates.crt" "$SELF_SIGNED_G4" \
            && bundle_extract "$CERTDIR/ca-certificates.crt" "$PINNED_ROOT" > "$tmp/pinned.pem" 2>/dev/null \
            && openssl verify -CAfile "$tmp/pinned.pem" "${untrusted_args[@]}" "$tmp/leaf.pem" >/dev/null 2>&1; then
            pinned_ok=1
        fi
        if [ "$pinned_ok" -eq 1 ]; then
            d_ok "실제 서명이 신뢰 목록으로 핀 루트까지 검증됨 / real signature verifies up to the pinned root"
        else
            d_bad "실제 서명이 핀 루트(DigiCert Assured ID Root CA)에 도달하지 않습니다 / real signature does NOT reach the pinned root"
        fi
        if printf '%s' "$verify_out" | grep -q 'depth='; then
            printf '%s\n' "$verify_out" | grep 'depth=' | while IFS= read -r line; do d_info "$line"; done
        fi
    else
        d_bad "실제 서명이 신뢰 목록으로 검증되지 않습니다 / real signature does NOT verify"
        printf '%s\n' "$verify_out" | tail -3 | while IFS= read -r line; do d_info "$line"; done
        d_info "위 다른 항목이 전부 ✓ 라도, 이 DLL 기준으로는 체인이 핀 루트에 도달하지"
        d_info "못한다는 뜻입니다 — install/run이 이 DLL을 실제로 실행하는 그 Wine 세션에"
        d_info "적용됐는지 다시 확인하세요 (오래된 wineserver 재사용, 중첩 컨테이너에서"
        d_info "PRESSURE_VESSEL_IMPORT_CA_CERTS 미전파 등)."
    fi
    rm -rf "$tmp"
}

# 래퍼 안에서 재실행되는 부분 — 신뢰 목록 교체가 실제로 합성됐는지 확인한다.
doctor_inside() {
    local b=/etc/ssl/certs/ca-certificates.crt
    if [ ! -r "$b" ]; then
        d_bad "네임스페이스 안에 $b 가 없습니다 / missing inside the namespace"; return
    fi
    if bundle_has "$b" "$SELF_SIGNED_G4"; then
        d_bad "네임스페이스 안 신뢰 목록에 자체서명 G4 가 남아 있습니다 / self-signed G4 still visible"
        d_info "신뢰 목록 자체가 잘못됐거나(위 1번 확인), bwrap 바인드가 합성되지"
        d_info "않았습니다(Flatpak 샌드박스 등)."
    else
        d_ok "네임스페이스 안 신뢰 목록에서 자체서명 G4 제외됨 / self-signed G4 hidden inside"
    fi
    if bundle_has "$b" "$PINNED_ROOT"; then
        d_ok "네임스페이스 안에 핀 대상 루트 있음 / pinned root visible inside"
    else
        d_bad "네임스페이스 안에 핀 대상 루트가 없습니다 / pinned root missing inside"
    fi
}

cmd_doctor() {
    if [ "${1:-}" = "--inside" ]; then doctor_inside; exit "$DOCTOR_FAIL"; fi
    check_deps

    d_head "1. 호스트 신뢰 목록 / host trust list"
    local src; src="$(host_bundle)"
    d_ok "시스템 CA 번들 / system bundle: $src"
    if [ ! -f "$CERTDIR/ca-certificates.crt" ]; then
        d_bad "신뢰 목록이 없습니다 / trust list not built  →  $(shell_path "$SELF") install"
    else
        local stamp cur
        stamp="$(cat "$CERTDIR/.built-from" 2>/dev/null || true)"
        cur="$(sha256sum "$src" | cut -d' ' -f1)"
        if [ "$stamp" = "$cur" ]; then
            d_ok "신뢰 목록 최신 / trust list up to date ($(find "$CERTDIR" -maxdepth 1 -type f | wc -l) files)"
        else
            d_warn "시스템 번들이 바뀌었습니다 — 다음 실행 때 자동 재생성됩니다 / stale, will rebuild"
        fi
        if [ -f "$CERTDIR/ca-bundle.crt" ]; then
            d_ok "ca-certificates.crt + ca-bundle.crt 존재 / both bundle names present"
        else
            d_bad "ca-bundle.crt 가 없습니다 / missing (pressure-vessel 이 요구합니다)"
        fi
        if [ "$(find "$CERTDIR" -maxdepth 1 -name '*.0' | wc -l)" -gt 0 ]; then
            d_ok "c_rehash 레이아웃 존재 / rehash symlinks present"
        else
            d_bad "c_rehash 심볼릭 링크가 없습니다 / rehash layout missing  →  $(shell_path "$SELF") install"
        fi
        if [ -e "$CERTDIR/244b5494.0" ]; then
            d_ok "pressure-vessel 확인용 루트(244b5494.0) 존재 / pressure-vessel sentinel present"
        else
            d_bad "pressure-vessel 확인용 루트(244b5494.0)가 없습니다 / pressure-vessel sentinel missing  →  $(shell_path "$SELF") install"
        fi
        if bundle_has "$CERTDIR/ca-certificates.crt" "$SELF_SIGNED_G4"; then
            d_bad "신뢰 목록에 자체서명 G4 가 남아 있습니다 / self-signed G4 still in the trust list"
        else
            d_ok "자체서명 G4 제외됨 / self-signed G4 excluded"
        fi
        if bundle_has "$CERTDIR/ca-certificates.crt" "$PINNED_ROOT"; then
            d_ok "핀 대상 루트 DigiCert Assured ID Root CA 있음 / pinned root present"
        else
            d_bad "핀 대상 루트가 없습니다 / pinned root missing  →  $(shell_path "$SELF") install"
            d_info "이게 없으면 체인이 올라갈 앵커가 없어 픽스가 동작할 수 없습니다"
        fi
        # 교차인증서가 실제로 핀 루트까지 검증되는지 — 이 픽스의 핵심을 그대로 확인한다.
        local tmp; tmp="$(mktemp)"; write_cross_pem "$tmp"
        if openssl verify -CAfile "$CERTDIR/ca-certificates.crt" "$tmp" >/dev/null 2>&1; then
            d_ok "교차인증서 → 핀 루트 검증 성공 / cross-certificate verifies up to the pinned root"
        else
            d_bad "교차인증서가 핀 루트까지 검증되지 않습니다 / cross-certificate does not verify"
            d_info "$(openssl verify -CAfile "$CERTDIR/ca-certificates.crt" "$tmp" 2>&1 | tail -2)"
        fi
        rm -f "$tmp"

        d_head "2. 래퍼 네임스페이스 / inside the wrapper"
        build_binds
        if ! bwrap --dev-bind / / "${BINDS[@]}" -- "$SELF" doctor --inside; then
            DOCTOR_FAIL=$((DOCTOR_FAIL + 1))
        fi

        # 위 2번은 raw bwrap 안이라 우리 마스킹이 잘 합성됐는지만 보여준다. Steam으로
        # 실행하면 게임은 실제로 그 위에 pressure-vessel 이 만드는 별도 컨테이너에서
        # 돈다 — 그 컨테이너는 PRESSURE_VESSEL_IMPORT_CA_CERTS=1 이 실제로 먹혔을 때만
        # 우리 신뢰 목록을 쓰고, 아니면 조용히 자기 자신의 번들(자체서명 G4 포함)로
        # 대체한다. 여기서만 잡히는 실패가 있다 — doctor가 전부 ✓인데 실제 게임은
        # 계속 깨지는 사례의 원인이 대개 이거다.
        local runtime; runtime="$(find_steam_runtime 2>/dev/null || true)"
        if [ -n "$runtime" ]; then
            d_head "2b. Steam Linux Runtime 컨테이너 / inside the Steam Linux Runtime container"
            d_info "런타임 / runtime: $runtime"
            local out rc; out="$(mktemp)"
            bwrap --dev-bind / / "${BINDS[@]}" -- \
                env PRESSURE_VESSEL_IMPORT_CA_CERTS=1 \
                "$runtime" -- "$SELF" doctor --inside >"$out" 2>&1 && rc=0 || rc=$?
            if [ "$rc" -ne 0 ]; then
                d_bad "Steam Linux Runtime 컨테이너 안에서 실패 / fails inside the container"
                d_info "pressure-vessel이 호스트 인증서 임포트를 건너뛰었을 수 있습니다."
                d_info "PRESSURE_VESSEL_VERBOSE=1로 재실행하면 'Not importing host CA"
                d_info "certificates' 로그로 확인할 수 있습니다."
            fi
            sed 's/^/  /' "$out"
            rm -f "$out"
        fi
    fi

    d_head "3. Wine 프리픽스 / Wine prefix"
    local pfx why line; why="$(mktemp)"
    # die 는 서브셸을 끝내므로 || 는 치환 바깥에 둬야 한다.
    pfx="$(target_prefix 2>"$why")" || pfx=""
    if [ -z "$pfx" ]; then
        d_bad "프리픽스를 찾지 못했습니다 / prefix not found  →  OW_PREFIX=... $(shell_path "$SELF") install"
        # 못 찾음, 여러 개, 잘못된 OW_PREFIX 중 무엇인지 원래 오류로 알린다.
        while IFS= read -r line; do d_info "$line"; done \
            < <(sed 's/^\x1b\[[0-9;]*m[^ ]*\x1b\[0m //' "$why")
    else
        d_ok "프리픽스 / prefix: $pfx"
        if cert_installed "$pfx"; then
            d_ok "교차서명 인증서가 CA 저장소에 정상 등록됨 / cross-certificate stored and valid"
        elif [ -n "$(reg_cert_sha1 "$pfx" CA "$CROSS_G4")" ]; then
            d_bad "CA 저장소의 Blob 이 교차서명 인증서가 아닙니다 / stored blob is not the expected cert"
        else
            d_bad "교차서명 인증서가 없습니다 / cross-certificate missing  →  $(shell_path "$SELF") install"
        fi
        if self_signed_root_present "$pfx"; then
            d_bad "프리픽스 Root 에 자체서명 G4 가 남아 있습니다 / self-signed G4 still in the prefix Root store"
            d_info "체인이 여기서 끝나 픽스가 무효화됩니다  →  $(shell_path "$SELF") install"
        else
            d_ok "프리픽스 Root 에 자체서명 G4 없음 / self-signed G4 absent from the prefix Root store"
        fi
        d_info "참고: system.reg 를 grep 하면 Software\\\\Wine\\\\HostImportedCertificates 에"
        d_info "      지문이 남아 있을 수 있습니다. Wine 내부 장부일 뿐 신뢰 저장소가 아닙니다."
        local dll
        dll="$(find "$pfx" -maxdepth 8 -name gamescale64.dll -type f -print -quit 2>/dev/null || true)"
        if [ -n "$dll" ]; then
            d_ok "gamescale64.dll: $dll"
            if [ -f "$CERTDIR/ca-certificates.crt" ]; then
                check_dll_chain "$dll" "$pfx"
            else
                d_warn "신뢰 목록이 없어 실제 서명 검증은 건너뜁니다 / trust list missing, skipping real-signature check"
            fi
        else
            d_bad "프리픽스 안에서 gamescale64.dll 을 찾지 못했습니다 / not found in this prefix"
        fi
    fi
    rm -f "$why"

    d_head "4. 실행 중인 세션 / running sessions"
    local live; live="$(live_sessions)"
    if [ -z "$live" ]; then
        d_ok "래퍼 밖에서 실행 중인 프로세스 없음 / nothing running outside the wrapper"
    else
        d_bad "실행 중 / running: $live"
        d_info "래퍼 밖 세션에는 픽스가 적용되지 않습니다: pkill -f Battle.net; pkill -x wineserver"
    fi

    d_head "5. 환경 / environment (이슈에 붙여 주세요)"
    d_info "$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
    d_info "kernel : $(uname -r)"
    d_info "bwrap  : $(bwrap --version 2>/dev/null || echo unknown)"
    d_info "openssl: $(openssl version 2>/dev/null || echo unknown)"
    d_info "script : $SELF"

    echo
    if [ "$DOCTOR_FAIL" -eq 0 ]; then
        msg "이상 없음 / no problems found."
        echo "     그래도 실패한다면 내부 예외가 0xC06D007E 가 맞는지 확인하세요:"
        echo "     If it still fails, confirm the inner exception really is 0xC06D007E:"
        echo "       PROTON_LOG=\"+timestamp,+pid,+tid,+seh,+chain,+crypt,+wintrust\" %command%"
        echo "       grep -n 'c06d007e' \$HOME/steam-*.log"
    else
        warn "$DOCTOR_FAIL 개 항목이 실패했습니다 / $DOCTOR_FAIL check(s) failed."
        return 1
    fi
}

# install 기록에 있는 프리픽스면 0 이고, RECORDED_AS 에 기록된 경로를 넣는다.
RECORDED_AS=""
find_record() {
    local p
    RECORDED_AS=""
    load_records || true    # 읽기만 한다. 기록이 손상됐어도 게임 실행은 막지 않는다.
    if in_list "$1" "${RECORDS[@]}"; then RECORDED_AS="$1"; return 0; fi
    for p in "${RECORDS[@]}"; do
        if [[ "$p" -ef "$1" ]]; then RECORDED_AS="$p"; return 0; fi
    done
    return 1
}

# run 의 매 실행 정리. 되돌릴 수 없는 삭제는 하지 않되, 게임 실행은 막지 않는다.
purge_before_run() {
    local pfx="$1" bak="$1/system.reg.bak-overwatch-nexon-fix"
    # 교차서명 인증서를 먼저 보므로 forget 했거나 기록을 잃은 프리픽스도 계속 동작한다.
    # 백업 파일은 uninstall 뒤에도 남으므로 근거로 쓰지 않는다.
    if ! cert_installed "$pfx"; then
        if ! find_record "$pfx"; then
            warn "install 하지 않은 프리픽스라 레지스트리를 바꾸지 않습니다. 이대로는 픽스가 동작하지 않습니다.
   Not installed on this prefix, so its registry is left alone; the fix will not work until you run:
     OW_PREFIX=$(shell_path "$pfx") $(shell_path "$SELF") install"
            return 0
        fi
        # 런처가 프리픽스를 다시 만들면 기록만 남고 인증서는 없다. forget 에는 기록된 경로를 준다.
        warn "설치 기록은 있지만 교차서명 인증서가 없는 프리픽스입니다. 여기서는 픽스가 동작하지 않습니다. 다시 install 하거나, 쓰지 않는 곳이면 기록을 지우세요.
   Recorded as installed but the cross-certificate is missing; the fix will not work there.
     OW_PREFIX=$(shell_path "$pfx") $(shell_path "$SELF") install
     $(shell_path "$SELF") forget $(shell_path "$RECORDED_AS")"
    fi
    self_signed_root_present "$pfx" || return 0
    # install 때 바꿀 것이 없었던 프리픽스에는 백업이 없다.
    if [ ! -f "$bak" ] || backup_damaged "$pfx"; then
        if ! backup_registry "$pfx"; then
            warn "백업하지 못해 자체서명 G4 를 지우지 않습니다 / backup failed; self-signed G4 not removed: $bak"
            return 0
        fi
        echo "     백업 / backup: $bak"
    fi
    # 새 파일을 다 쓴 뒤 교체하므로 실패해도 system.reg 는 그대로다.
    purge_self_signed_root "$pfx" 2>/dev/null \
        || warn "자체서명 G4 를 지우지 못했습니다. 이대로는 픽스가 동작하지 않을 수 있습니다. 쓰기 권한과 디스크 공간을 확인하세요.
   Could not remove the self-signed G4; the fix may not work. Check permissions and disk space: $pfx"
}

# run 이 정리할 프리픽스를 RUN_TARGETS 에 모은다. OW_PREFIX 가 있으면 그곳뿐이다.
# 없으면 install 한 곳 전부와, 런처가 환경 변수로 넘긴 곳이다. 환경 변수만 믿지 않는
# 이유: 일반 셸에 남은 값일 수 있고, `run env WINEPREFIX=… wine` 처럼 여기서는 보이지
# 않을 수도 있다.
RUN_TARGETS=()
add_run_target() {
    local p
    [ -f "$1/system.reg" ] || return 0
    for p in "${RUN_TARGETS[@]}"; do
        [ "$p" -ef "$1" ] && return 0
    done
    RUN_TARGETS+=("$1")
}

collect_run_targets() {
    local p last
    RUN_TARGETS=()
    if [ -n "${OW_PREFIX:-}" ]; then
        p="$(resolve_prefix)" && RUN_TARGETS=("$p")
        return 0
    fi
    load_records || true    # 읽기만 한다.
    for p in "${RECORDS[@]}"; do add_run_target "$p"; done
    # Proton 은 WINEPREFIX 를 STEAM_COMPAT_DATA_PATH/pfx 로 덮어쓰므로 이쪽이 먼저다.
    if [ -n "${STEAM_COMPAT_DATA_PATH:-}" ] && [ -f "$STEAM_COMPAT_DATA_PATH/pfx/system.reg" ]; then
        add_run_target "$(readlink -f "$STEAM_COMPAT_DATA_PATH/pfx")"
    elif [ -n "${WINEPREFIX:-}" ] && [ -f "$WINEPREFIX/system.reg" ]; then
        add_run_target "$(readlink -f "$WINEPREFIX")"
    fi
    # 마지막 설치 기록을 쓸 수 없으면 자동 탐색도 한다.
    last="$(cat "$STATE_DIR/prefix" 2>/dev/null || true)"
    if [ -z "$last" ] || [ ! -f "$last/system.reg" ]; then
        if [ ${#RUN_TARGETS[@]} -eq 0 ]; then
            p="$(target_prefix)" && add_run_target "$p"
        else
            p="$(target_prefix 2>/dev/null)" && add_run_target "$p"
        fi
    fi
    return 0
}

cmd_run() {
    [ $# -gt 0 ] || die "run 뒤에 실행할 명령이 없습니다 / no command given after 'run'.
   Steam 실행 옵션이라면 '%command%' 를 함께 넣어야 합니다."
    check_deps
    build_certdir

    # install 이후 게임을 한 번 플레이하고 나면 (경로는 아직 불명) 프리픽스 Root 에
    # 자체서명 G4 가 다시 채워져 있을 수 있다 — 그러면 신뢰 목록을 아무리 잘 만들어도
    # 소용없다(purge_self_signed_root 주석 참고). install 때만 지우면 다음 실행부터
    # 다시 깨지므로, 매 실행 전에도 지운다. wineserver 가 떠 있으면 우리가 지운
    # 레지스트리를 wineserver 가 자기 메모리 상태로 덮어쓸 수 있으므로 그때는 건드리지
    # 않고 경고만 한다.
    if [ -z "$(live_sessions)" ]; then
        local pfx
        collect_run_targets
        for pfx in "${RUN_TARGETS[@]}"; do
            purge_before_run "$pfx"
        done
        if [ ${#RUN_TARGETS[@]} -eq 0 ]; then
            warn "프리픽스를 정하지 못해 레지스트리를 확인하지 않고 실행합니다. 픽스가 동작하지 않을 수 있습니다.
   No prefix selected; launching without checking the registry. The fix may not work."
        fi
    fi
    warn_live_sessions

    build_binds
    # 인증서 교체는 이 프로세스의 마운트 네임스페이스 안에서만 유효하다.
    # PRESSURE_VESSEL_IMPORT_CA_CERTS=1 은 Steam 런타임 컨테이너가 자기 내장
    # 인증서 대신 이걸 쓰게 만든다. Steam 을 쓰지 않는 경우엔 무해하게 무시된다.
    exec bwrap --dev-bind / / "${BINDS[@]}" -- \
        env PRESSURE_VESSEL_IMPORT_CA_CERTS=1 "$@"
}

# 래퍼를 쓸 수 없는 환경(Bottles, 일부 Flatpak 구성)을 위해, 시스템 신뢰 저장소에서
# 직접 제외할 수 있도록 자체서명 G4 인증서를 PEM 으로 꺼내 준다.
# 주의: 이 방식은 시스템 전체에 영향을 주며, Steam 런타임 컨테이너에는 효과가 없다.
cmd_export_root() {
    local out="${1:-./DigiCert_Trusted_Root_G4_self_signed.pem}"
    check_deps openssl python3
    OW_SRC="$(host_bundle)" OW_OUT="$out" OW_WANT="$SELF_SIGNED_G4" python3 - <<'PY'
import os, subprocess, tempfile
src, out, want = os.environ["OW_SRC"], os.environ["OW_OUT"], os.environ["OW_WANT"]
blocks, cur = [], []
for line in open(src, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("-----BEGIN CERTIFICATE-----"): cur = [line]
    elif line.startswith("-----END CERTIFICATE-----"):
        cur.append(line); blocks.append("\n".join(cur)); cur = []
    elif cur: cur.append(line)
for b in blocks:
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(b + "\n"); f.flush()
        fp = subprocess.run(["openssl", "x509", "-in", f.name, "-noout", "-fingerprint",
                             "-sha1"], capture_output=True, text=True).stdout
    if fp.strip().split("=")[-1].replace(":", "").upper() == want:
        open(out, "w").write(b + "\n")
        raise SystemExit(0)
raise SystemExit("시스템 CA 번들에 자체서명 DigiCert Trusted Root G4 가 없습니다.\n"
                 "Self-signed DigiCert Trusted Root G4 not present in the system bundle.")
PY
    msg "저장 완료 / written: $out"
    echo "     이 인증서를 시스템 신뢰 목록에서 제외하는 방법은 README 를 보세요."
    echo "     See the README for how to blacklist it system-wide."
}

# 프리픽스 하나를 되돌린다. 되돌리지 못해 나중에 다시 시도해야 하면 1.
uninstall_prefix() {
    local pfx="$1"
    if [ ! -f "$pfx/system.reg" ] || [ ! -r "$pfx/system.reg" ]; then
        warn "되돌리지 못함 (없거나 접근할 수 없음) / not reverted (missing or inaccessible): $pfx"
        return 1
    fi
    local bak="$pfx/system.reg.bak-overwatch-nexon-fix" lost=0
    # 백업이 손상됐어도 교차서명 인증서는 지운다. 자체서명 G4 를 정말 잃는 것은 우리가
    # 바꾼 흔적(교차서명 인증서 항목)은 있는데 G4 가 없는 경우뿐이다.
    if backup_damaged "$pfx" && cross_entry_present "$pfx" && ! self_signed_root_present "$pfx"; then
        lost=1
    fi
    if [ -f "$bak" ]; then
        if ! revert_cert_entries "$pfx"; then
            warn "되돌리지 못함 (복원 실패) / not reverted (restore failed): $pfx"
            return 1
        fi
        msg "프리픽스의 인증서 항목 복원 / prefix certificate entries restored: $pfx"
        remove_stale_backup_tmp "$pfx"
        # 설치 전부터 있었거나, 설치 뒤에 다시 만든 백업(purge_before_run)이다. 구별할 수 없다.
        if cert_installed "$pfx"; then
            warn "교차서명 인증서는 백업에도 있어 남겨 두었습니다. 설치 전부터 있던 것인지 알 수 없습니다 (무해합니다)
   The cross-certificate is also in the backup, so it was kept; it may predate the install (harmless): $pfx"
        fi
        if [ "$lost" -eq 1 ]; then
            warn "자체서명 G4 는 되돌리지 못했습니다 (백업이 비어 있거나 손상됨). 교차서명 인증서는 지웠습니다. 온전한 백업 사본이 있으면 그 파일을 바꾼 뒤, 없으면 그대로 uninstall 을 한 번 더 실행해 기록을 정리하세요
   The self-signed G4 could not be restored (the backup is empty or damaged); the cross-certificate was removed. Put a good copy in its place if you have one, then run uninstall again (without one, that just clears the record): $bak"
            return 1
        fi
    else
        warn "백업이 없어 레지스트리는 그대로 둡니다 (교차서명 인증서는 무해합니다)
   No backup found; leaving the registry as is (the certificate is harmless): $pfx"
    fi
}

# 이전 버전은 마지막 프리픽스만 저장했으므로, 그 전에 설치한 곳은 기록에 없다.
# 백업 파일과 교차서명 인증서가 둘 다 남은 프리픽스를 찾아 알려 준다 (건드리지는 않는다).
# 백업에도 그 인증서가 있으면 설치 전부터 있던 것이므로 알리지 않는다.
# 인자: 이번에 이미 다룬 프리픽스
report_unrecorded_prefixes() {
    local p
    while IFS= LC_ALL=C read -r p; do
        [ -n "$p" ] || continue
        in_list "$p" "$@" && continue
        [ -f "$p/system.reg.bak-overwatch-nexon-fix" ] && cert_installed "$p" || continue
        [ "$(_reg_cert_extract "$p" CA "$CROSS_G4" sha1 system.reg.bak-overwatch-nexon-fix)" != "$CROSS_G4" ] \
            || continue
        warn "기록에 없지만 설치 흔적이 남은 프리픽스 / unrecorded prefix still has the fix: $p
     OW_PREFIX=$(shell_path "$p") $(shell_path "$SELF") uninstall"
    done < <(find_prefixes 2>/dev/null || true)
}

cmd_uninstall() {
    local p t targets=() others=() failed=() remaining=()
    lock_records
    require_records
    # OW_PREFIX 가 있으면 그곳만, 없으면 기록된 모든 프리픽스를 되돌린다.
    if [ -n "${OW_PREFIX:-}" ] || [ ${#RECORDS[@]} -eq 0 ]; then
        t="$(resolve_prefix)"
        targets=("$t")
        for p in "${RECORDS[@]}"; do
            # -ef: 설치 뒤에 링크로 바뀐 경로도 같은 프리픽스로 본다.
            [[ "$p" == "$t" || "$p" -ef "$t" ]] || others+=("$p")
        done
    else
        targets=("${RECORDS[@]}")
    fi
    if pgrep -x wineserver >/dev/null 2>&1; then
        die "wineserver 가 실행 중입니다 / wineserver is running.
   게임·런처·Steam 을 종료한 뒤 다시 실행하세요."
    fi
    check_deps python3
    for p in "${targets[@]}"; do
        uninstall_prefix "$p" || failed+=("$p")
    done

    report_unrecorded_prefixes "${targets[@]}" "${others[@]}"

    # 설치 순서를 유지한다. 기록에 없던 실패 대상은 앞에 둔다.
    for p in "${failed[@]}"; do
        in_list "$p" "${RECORDS[@]}" || remaining+=("$p")
    done
    for p in "${RECORDS[@]}"; do
        if in_list "$p" "${failed[@]}" "${others[@]}"; then remaining+=("$p"); fi
    done

    if [ ${#remaining[@]} -eq 0 ]; then
        rm -rf "$STATE_DIR"
        msg "제거 완료 / removed."
    else
        # 남은 곳의 기록을 지우면 다음 uninstall 이 찾지 못하므로 상태를 남긴다.
        keep_records "${remaining[@]}"
        warn "일부만 제거했습니다. 아직 되돌리지 않은 프리픽스 / partially removed; still not reverted:"
        for p in "${remaining[@]}"; do
            echo "   · $p" >&2
            if [ -f "$p/system.reg" ] && [ -r "$p/system.reg" ]; then
                echo "     OW_PREFIX=$(shell_path "$p") $(shell_path "$SELF") uninstall" >&2
            else
                echo "     없거나 접근할 수 없습니다. 다시 접근할 수 있게 한 뒤 uninstall 하거나, 옮겼거나 지웠다면 기록만 지우세요:" >&2
                echo "     Missing or inaccessible. Restore access and uninstall, or if it was moved or deleted, drop its record:" >&2
                echo "     $(shell_path "$SELF") forget $(shell_path "$p")" >&2
            fi
        done
        echo "     신뢰 목록과 기록은 남겨 두었습니다 / trust list and records were kept: $STATE_DIR" >&2
    fi
    echo "     런처의 실행 옵션/래퍼 설정에서도 이 스크립트를 지워 주세요."
    echo "     Remember to remove the wrapper from your launcher's settings too."
    [ ${#failed[@]} -eq 0 ]
}

# 옮겼거나 지운 프리픽스의 기록 하나만 지운다. 프리픽스는 건드리지 않는다.
cmd_forget() {
    [ $# -eq 1 ] && [ -n "$1" ] || die "기록을 지울 프리픽스 경로 하나를 주세요 / usage: forget <prefix>"
    local want="$1" p rest=()
    lock_records
    require_records
    in_list "$want" "${RECORDS[@]}" || want="$(readlink -m -- "$want")"
    in_list "$want" "${RECORDS[@]}" || die "기록에 없는 경로입니다 / not a recorded prefix: $1"
    for p in "${RECORDS[@]}"; do
        [[ "$p" == "$want" ]] || rest+=("$p")
    done
    if [ ${#rest[@]} -eq 0 ]; then
        rm -rf "$STATE_DIR"
    else
        keep_records "${rest[@]}"
    fi
    warn "기록만 지웠습니다. 이 프리픽스는 되돌리지 않았습니다.
   Record removed only; this prefix was NOT reverted: $want
   다시 접근할 수 있게 되면 / if it becomes accessible again:
     OW_PREFIX=$(shell_path "$want") $(shell_path "$SELF") uninstall"
    if [ ${#rest[@]} -eq 0 ]; then
        msg "남은 기록이 없어 신뢰 목록도 지웠습니다 / no records left; trust list removed too."
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        install)     shift; cmd_install     "$@" ;;
        status)      shift; cmd_status      "$@" ;;
        doctor)      shift; cmd_doctor      "$@" ;;
        run)         shift; cmd_run         "$@" ;;
        uninstall)   shift; cmd_uninstall   "$@" ;;
        forget)      shift; cmd_forget      "$@" ;;
        export-root) shift; cmd_export_root "$@" ;;
        *)
            b="$(basename "$SELF")"
            cat >&2 <<USAGE
오버워치(넥슨) 리눅스 오류 0xE01300B0 해결
Fix for Overwatch (Nexon KR) error 0xE01300B0 on Linux

  $b install       설치 / install (once)
  $b status        상태 확인 / show status
  $b doctor        정밀 진단 / full diagnostics (문제가 생기면 이것부터)
  $b run <cmd>     래퍼로 게임 실행 / launch through the wrapper
  $b uninstall     되돌리기 / revert
  $b forget <pfx>  옮겼거나 지운 프리픽스의 기록만 삭제 / drop the record of a moved or deleted prefix
  $b export-root   자체서명 G4 인증서 추출 / export the self-signed root (see README)

프리픽스를 직접 지정하려면 / to pick the prefix manually:
  OW_PREFIX=/path/to/prefix $b install

런처 설정에 넣을 전체 경로 / full path for launcher settings:
  $SELF
USAGE
            exit 2 ;;
    esac
fi
