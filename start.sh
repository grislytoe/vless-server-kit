#!/usr/bin/env bash
# A complete function is parsed before execution when launched through curl | bash.
# shellcheck source-path=SCRIPTDIR
main() {
    set -Eeuo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    unset PYTHONPATH PYTHONHOME
    umask 077
    die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
    UPDATE=false
    CHANGE_OUTBOUND=false
    NEW_OUTBOUND=""
    for arg in "$@"; do
        case "$arg" in
            --update) UPDATE=true ;;
            --change-outbound) CHANGE_OUTBOUND=true ;;
            --change-outbound=*) CHANGE_OUTBOUND=true; NEW_OUTBOUND=${arg#--change-outbound=} ;;
            *) die "Unknown option: $arg (supported: --update, --change-outbound[=IP])" ;;
        esac
    done
    [[ "$UPDATE" != true || "$CHANGE_OUTBOUND" != true ]] || die "Choose update or IP change, not both."
    [[ $EUID -eq 0 ]] || die 'Run through sudo bash or from a root SSH session.'
    [[ -d /run/systemd/system ]] || die 'A full Ubuntu/Debian VPS with systemd is required.'
    if [[ "$UPDATE" == true || "$CHANGE_OUTBOUND" == true ]]; then
        [[ -f /var/lib/vless-optimized/settings.json ]] || die 'No managed VPN found; update refused.'
    fi
    # shellcheck source=/dev/null
    source /etc/os-release
    case "$ID:$VERSION_ID" in
        ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
        *) die "Unsupported operating system: $ID $VERSION_ID" ;;
    esac
    case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) die 'x86_64 or ARM64 is required.' ;; esac
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null || \
       ! command -v ip >/dev/null || ! command -v flock >/dev/null || \
       [[ ! -f /etc/ssl/certs/ca-certificates.crt ]]; then
        apt-get update
        apt-get install -y ca-certificates curl python3 iproute2 util-linux tar coreutils
    fi
    # Release snapshot: promoted only after real Linux service/browser checks pass.
    REVISION=4186e15e1103d0a0ed81140dea761a84ca1b5e2e
    ARCHIVE_SHA256=b2f2697a6f3ff8070bf14ea141b125f7cf40f6b65e4d717b6d46580d63f44444
    WORK=$(mktemp -d /tmp/vless-release.XXXXXXXX)
    trap '[[ "$WORK" == /tmp/vless-release.* ]] && rm -rf -- "$WORK"' EXIT
    curl --proto '=https' --tlsv1.2 -fSL --retry 3 --connect-timeout 15 --max-time 180 \
        "https://codeload.github.com/grislytoe/vless-server-kit/tar.gz/$REVISION" -o "$WORK/kit.tar.gz"
    printf '%s  %s\n' "$ARCHIVE_SHA256" "$WORK/kit.tar.gz" | sha256sum -c -
    tar -xzf "$WORK/kit.tar.gz" --strip-components=1 -C "$WORK"
    cd "$WORK"
    sha256sum --strict -c SHA256SUMS
    if [[ "$CHANGE_OUTBOUND" == true ]]; then
        change_args=()
        [[ -z "$NEW_OUTBOUND" ]] || change_args=(--outbound "$NEW_OUTBOUND")
        python3 change_outbound.py "${change_args[@]}"
        return
    fi
    if [[ "$UPDATE" == true ]]; then
        bash install.sh --update
        return
    fi
    DOMAIN=""; INBOUND=""; OUTBOUND=""
    # shellcheck source=inputs.sh
    source "$WORK/inputs.sh"
    collect_inputs
    args=("--domain=$DOMAIN" "--inbound=$INBOUND" "--outbound=$OUTBOUND")
    bash install.sh --check "${args[@]}"
    bash install.sh --install "${args[@]}"
}
main "$@"
