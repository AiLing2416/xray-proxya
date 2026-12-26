#!/bin/bash

# Xray-Proxya one-click installer. The public CLI and its private runtime
# components are always downloaded from one verified GitHub Release tag.
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'
REPO="AiLing2416/xray-proxya"

ASSUME_YES=false
ASSUME_NO=false
INSTALL_XRAY=""
XRAY_PINNED_VERSION="v26.12.22"
XRAY_VERSION="${XRAY_VERSION:-$XRAY_PINNED_VERSION}"
XRAY_PROXYA_TAG="${XRAY_PROXYA_TAG:-}"

for arg in "$@"; do
    case "$arg" in
        -y|--yes) ASSUME_YES=true ;;
        -n|--no) ASSUME_NO=true ;;
        --with-xray|--xray) INSTALL_XRAY=true ;;
        --without-xray|--no-xray) INSTALL_XRAY=false ;;
        -h|--help)
            echo "Usage: $0 [options]"
            echo "Options:"
            echo "  -y, --yes          Automatically confirm overwrite if existing binary is found"
            echo "  -n, --no           Abort installation if existing binary is found"
            echo "      --with-xray    Install/update Xray-core without prompting"
            echo "      --without-xray Skip Xray-core installation/update without prompting"
            echo "  -h, --help         Show this help message"
            echo "Environment:"
            echo "  XRAY_PROXYA_TAG    Release tag to install (default: latest)"
            exit 0
            ;;
    esac
done

cleanup() {
    [ -n "${WORK_DIR:-}" ] && rm -rf "$WORK_DIR" || true
}
trap cleanup EXIT

fail() {
    echo -e "${RED}❌ $*${NC}" >&2
    exit 1
}

has_tty() {
    (: </dev/tty) 2>/dev/null
}

strip_ansi() {
    local esc
    esc=$(printf '\033')
    tr -d '\r' | sed "s/${esc}\[[0-9;?]*[A-Za-z]//g"
}

parse_proxya_version_output() {
    local raw="$1" clean line tok ver="" is_slim="false"
    clean=$(printf '%s\n' "$raw" | strip_ansi)
    while IFS= read -r line; do
        if [[ "$line" =~ Xray-Proxya[[:space:]]+(v?[0-9]+(\.[0-9]+)+(-[A-Za-z0-9._-]+)?) ]]; then
            tok="${BASH_REMATCH[1]}"
            if [[ "$tok" == *-slim* ]]; then
                is_slim="true"
                tok="${tok//-slim/}"
            fi
            ver="${tok#v}"
            ver="${ver#V}"
            break
        fi
    done <<< "$clean"

    if [ -z "$ver" ]; then
        while IFS= read -r line; do
            if [[ "$line" =~ ^[[:space:]]*(v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?)[[:space:]]*$ ]]; then
                tok="${BASH_REMATCH[1]}"
                if [[ "$tok" == *-slim* ]]; then
                    is_slim="true"
                    tok="${tok//-slim/}"
                fi
                ver="${tok#v}"
                ver="${ver#V}"
                break
            fi
        done <<< "$clean"
    fi

    printf '%s|%s\n' "$ver" "$is_slim"
}

parse_xray_version_output() {
    local raw="$1" clean line ver=""
    clean=$(printf '%s\n' "$raw" | strip_ansi)
    while IFS= read -r line; do
        if [[ "$line" =~ (^|[[:space:]])Xray[[:space:]]+(v?[0-9]+\.[0-9]+(\.[0-9]+)*)([[:space:]]|$|\() ]]; then
            ver="${BASH_REMATCH[2]}"
            ver="${ver#v}"
            ver="${ver#V}"
            break
        fi
    done <<< "$clean"
    printf '%s\n' "$ver"
}

detect_proxya_bin() {
    local target_bin="$1" cand path_bin
    for cand in "$target_bin" "/usr/bin/xray-proxya"; do
        if [ -n "$cand" ] && [ -f "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    if path_bin=$(command -v xray-proxya 2>/dev/null) && [ -n "$path_bin" ] && [ -f "$path_bin" ]; then
        printf '%s\n' "$path_bin"
        return 0
    fi
    return 1
}

get_proxya_version() {
    local bin="$1" out="" parsed=""
    if [ -x "$bin" ]; then
        out=$("$bin" version 2>&1) || true
        parsed=$(parse_proxya_version_output "$out")
        if [ "${parsed%%|*}" = "" ]; then
            out=$("$bin" --version 2>&1) || true
            parsed=$(parse_proxya_version_output "$out")
        fi
        printf '%s\n' "$parsed"
    else
        printf '|false\n'
    fi
}

detect_xray_bin() {
    local share_xray="$1" cand path_bin
    for cand in "$share_xray" "/usr/bin/xray"; do
        if [ -n "$cand" ] && [ -f "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    if path_bin=$(command -v xray 2>/dev/null) && [ -n "$path_bin" ] && [ -f "$path_bin" ]; then
        printf '%s\n' "$path_bin"
        return 0
    fi
    return 1
}

get_xray_version() {
    local bin="$1" out=""
    if [ -x "$bin" ]; then
        out=$("$bin" version 2>&1) || true
        parse_xray_version_output "$out"
    fi
}

is_openwrt_apk_installed() {
    if [ -f /etc/openwrt_release ] && command -v apk >/dev/null 2>&1; then
        if apk info -e xray-proxya-slim >/dev/null 2>&1; then
            return 0
        fi
        if apk list -I 2>/dev/null | grep -q "xray-proxya"; then
            return 0
        fi
    fi
    return 1
}

if [ "${PROXYA_INSTALL_LIB_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

echo -e "${GREEN}🚀 Starting Xray-Proxya installation...${NC}"
command -v curl >/dev/null 2>&1 || fail "curl is required."
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required."

case "$(uname -m)" in
    x86_64)
        BIN_ARCH="amd64"
        XRAY_ARCH="64"
        APK_ARCH="x86_64"
        ;;
    aarch64|arm64)
        BIN_ARCH="arm64"
        XRAY_ARCH="arm64-v8a"
        APK_ARCH="aarch64"
        ;;
    *) fail "Unsupported architecture: $(uname -m)" ;;
esac

INSTALL_DIR="$HOME/.local/bin"
SHARE_BIN_DIR="$HOME/.local/share/xray-proxya/bin"
if [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/root/.local/bin"
    SHARE_BIN_DIR="/root/.local/share/xray-proxya/bin"
fi
TARGET_BIN="$INSTALL_DIR/xray-proxya"

IS_OPENWRT=false
[ -f /etc/openwrt_release ] && IS_OPENWRT=true

USE_APK=false
if is_openwrt_apk_installed; then
    USE_APK=true
fi

EXISTING_BIN=$(detect_proxya_bin "$TARGET_BIN") || EXISTING_BIN=""
HAS_EXISTING=false
if [ -n "$EXISTING_BIN" ] || [ "$USE_APK" = true ]; then
    HAS_EXISTING=true
fi

CURRENT_PROXYA_VER=""
IS_SLIM=false
if [ -n "$EXISTING_BIN" ]; then
    IFS='|' read -r CURRENT_PROXYA_VER IS_SLIM <<< "$(get_proxya_version "$EXISTING_BIN")"
fi

if [ "$HAS_EXISTING" = true ]; then
    if [ -n "$CURRENT_PROXYA_VER" ]; then
        echo -e "${YELLOW}⚠️ Found existing installation at: ${EXISTING_BIN:-/usr/bin/xray-proxya} (v$CURRENT_PROXYA_VER)${NC}"
    else
        echo -e "${YELLOW}⚠️ Found existing installation at: ${EXISTING_BIN:-/usr/bin/xray-proxya}${NC}"
    fi
    if [ "$ASSUME_NO" = true ]; then
        echo "Installation cancelled (-n/--no specified)."; exit 0
    fi
fi

# Resolve latest once (unless XRAY_PROXYA_TAG is specified), then use that
# immutable tag for every asset. Two independent releases/latest URLs could
# otherwise briefly select different versions while a release is being published.
if [ -n "$XRAY_PROXYA_TAG" ]; then
    RELEASE_TAG="$XRAY_PROXYA_TAG"
else
    RELEASE_URL=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || fail "Cannot resolve latest release."
    RELEASE_TAG=${RELEASE_URL##*/}
    case "$RELEASE_TAG" in
        v*) ;;
        *) fail "Unexpected latest release URL: $RELEASE_URL" ;;
    esac
fi

TARGET_PROXYA_VER="${RELEASE_TAG#v}"
TARGET_PROXYA_VER="${TARGET_PROXYA_VER#V}"
TARGET_PROXYA_VER="${TARGET_PROXYA_VER%-slim}"

SAME_PROXYA_VER=false
if [ -n "$CURRENT_PROXYA_VER" ] && [ "$CURRENT_PROXYA_VER" = "$TARGET_PROXYA_VER" ]; then
    SAME_PROXYA_VER=true
fi

SKIP_PROXYA=false
if [ "$HAS_EXISTING" = true ]; then
    if [ "$ASSUME_YES" = true ]; then
        echo "ℹ️ Auto-confirming overwrite (-y/--yes specified)."
    elif [ "$SAME_PROXYA_VER" = true ]; then
        PROMPT_MSG="Xray-Proxya is already at $RELEASE_TAG. Reinstall / overwrite? [N/y]: "
        if has_tty; then
            read -r -p "$PROMPT_MSG" CHOICE < /dev/tty || CHOICE=""
            case "$CHOICE" in
                [Yy]*) ;;
                *)
                    if [ "$INSTALL_XRAY" = "true" ]; then
                        echo "ℹ️ Skipping Xray-Proxya overwrite."
                        SKIP_PROXYA=true
                    else
                        echo "Installation cancelled."; exit 0
                    fi
                    ;;
            esac
        elif [ -t 0 ]; then
            read -r -p "$PROMPT_MSG" CHOICE || CHOICE=""
            case "$CHOICE" in
                [Yy]*) ;;
                *)
                    if [ "$INSTALL_XRAY" = "true" ]; then
                        echo "ℹ️ Skipping Xray-Proxya overwrite."
                        SKIP_PROXYA=true
                    else
                        echo "Installation cancelled."; exit 0
                    fi
                    ;;
            esac
        else
            echo "ℹ️ Non-interactive shell detected; Xray-Proxya is already at $RELEASE_TAG, skipping overwrite."
            SKIP_PROXYA=true
        fi
    else
        if [ -n "$CURRENT_PROXYA_VER" ]; then
            PROMPT_MSG="Update Xray-Proxya (v$CURRENT_PROXYA_VER -> $RELEASE_TAG)? [Y/n]: "
        else
            PROMPT_MSG="Overwrite / update it to $RELEASE_TAG? [Y/n]: "
        fi
        if has_tty; then
            read -r -p "$PROMPT_MSG" CHOICE < /dev/tty || CHOICE=""
            case "$CHOICE" in
                [Nn]*) echo "Installation cancelled."; exit 0 ;;
            esac
        elif [ -t 0 ]; then
            read -r -p "$PROMPT_MSG" CHOICE || CHOICE=""
            case "$CHOICE" in
                [Nn]*) echo "Installation cancelled."; exit 0 ;;
            esac
        else
            echo "ℹ️ Non-interactive shell detected; updating."
        fi
    fi
fi

WORK_DIR=$(mktemp -d)

verify_asset() {
    local asset="$1" expected actual
    expected=$(awk -v asset="$asset" '$2 == asset { print $1; exit }' "$WORK_DIR/SHA256SUMS")
    [[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || fail "SHA256SUMS has no valid digest for $asset"
    actual=$(sha256sum "$WORK_DIR/$asset" | awk '{print $1}')
    [ "$actual" = "$expected" ] || fail "Integrity check failed for $asset"
}

DEST_BIN="${EXISTING_BIN:-$TARGET_BIN}"
if [ "$USE_APK" = true ]; then
    DEST_BIN="/usr/bin/xray-proxya"
fi
DEST_DIR="$(dirname "$DEST_BIN")"

SHELL_NAME=$(basename "${SHELL:-/bin/bash}")
RC_FILE="$HOME/.bashrc"
if [ "$SHELL_NAME" = "zsh" ]; then
    RC_FILE="$HOME/.zshrc"
elif [ "$SHELL_NAME" = "fish" ]; then
    RC_FILE="$HOME/.config/fish/config.fish"
elif [ "$(id -u)" -eq 0 ]; then
    RC_FILE="/root/.bashrc"
fi

if [ "$SKIP_PROXYA" = false ]; then
    if [ "$USE_APK" = true ]; then
        MAIN_ASSET="xray-proxya-slim_${TARGET_PROXYA_VER}-r1_${APK_ARCH}.apk"
    elif [ "$HAS_EXISTING" = true ] && [ "$IS_SLIM" = true ]; then
        MAIN_ASSET="xray-proxya-slim-linux-$BIN_ARCH"
    else
        MAIN_ASSET="xray-proxya-linux-$BIN_ARCH"
    fi

    PATHD_ASSET="pathd-linux-$BIN_ARCH"
    BASE_URL="https://github.com/$REPO/releases/download/$RELEASE_TAG"

    echo -e "⬇️ Downloading ${YELLOW}$RELEASE_TAG${NC} for $BIN_ARCH..."
    for asset in "$MAIN_ASSET" SHA256SUMS; do
        curl -fL --retry 3 --retry-delay 1 "$BASE_URL/$asset" -o "$WORK_DIR/$asset" || fail "Download failed: $asset"
    done

    if [ "$USE_APK" = true ]; then
        if awk -v asset="$MAIN_ASSET" '$2 == asset { found=1; exit } END { exit !found }' "$WORK_DIR/SHA256SUMS"; then
            verify_asset "$MAIN_ASSET"
        fi
    else
        verify_asset "$MAIN_ASSET"
    fi

    mkdir -p "$SHARE_BIN_DIR"

    if [ "$USE_APK" = true ]; then
        apk add --allow-untrusted "$WORK_DIR/$MAIN_ASSET" || fail "Failed to install package: $MAIN_ASSET"
        if [ -e "$DEST_BIN" ]; then
            rm -f "$SHARE_BIN_DIR/pathd"
            ln -sf "$DEST_BIN" "$SHARE_BIN_DIR/pathd" 2>/dev/null || true
        fi
        echo -e "${GREEN}✅ xray-proxya installed to: $DEST_BIN${NC}"
    else
        mkdir -p "$DEST_DIR"

        # Preserve the old private Xray-core location migration, but only after
        # the new release artifact was verified.
        OLD_CORE="$DEST_DIR/xray"
        if [ "$DEST_DIR" = "$INSTALL_DIR" ] && [ -f "$OLD_CORE" ]; then
            echo "📦 Moving legacy Xray core into private storage..."
            mv "$OLD_CORE" "$SHARE_BIN_DIR/xray"
        fi

        cp "$WORK_DIR/$MAIN_ASSET" "$DEST_DIR/.xray-proxya.new"
        chmod 0755 "$DEST_DIR/.xray-proxya.new"
        mv -f "$DEST_DIR/.xray-proxya.new" "$DEST_BIN"
        if command -v restorecon >/dev/null 2>&1; then
            restorecon -F "$DEST_BIN" 2>/dev/null || true
        fi

        # Multi-call symlink for pathd (saves ~4.5MB redundant Go runtime binary)
        rm -f "$SHARE_BIN_DIR/pathd"
        if ln -sf "$DEST_BIN" "$SHARE_BIN_DIR/pathd" 2>/dev/null; then
            echo -e "${GREEN}✅ pathd linked to: $DEST_BIN (multi-call)${NC}"
        else
            # Fallback for environments lacking symlink support: download standalone binary if available
            if curl -fsSL "$BASE_URL/$PATHD_ASSET" -o "$WORK_DIR/$PATHD_ASSET" 2>/dev/null && grep -q "$PATHD_ASSET" "$WORK_DIR/SHA256SUMS"; then
                verify_asset "$PATHD_ASSET"
                cp "$WORK_DIR/$PATHD_ASSET" "$SHARE_BIN_DIR/.pathd.new"
                chmod 0755 "$SHARE_BIN_DIR/.pathd.new"
                mv -f "$SHARE_BIN_DIR/.pathd.new" "$SHARE_BIN_DIR/pathd"
                echo -e "${GREEN}✅ pathd installed to: $SHARE_BIN_DIR/pathd${NC}"
            else
                cp -f "$DEST_BIN" "$SHARE_BIN_DIR/pathd"
                chmod 0755 "$SHARE_BIN_DIR/pathd"
                echo -e "${GREEN}✅ pathd copied from: $DEST_BIN${NC}"
            fi
        fi
        if command -v restorecon >/dev/null 2>&1; then
            restorecon -F "$SHARE_BIN_DIR/pathd" 2>/dev/null || true
        fi
        echo -e "${GREEN}✅ xray-proxya installed to: $DEST_BIN${NC}"

        if [[ ":$PATH:" != *":$DEST_DIR:"* ]]; then
            if ! grep -qF "$DEST_DIR" "$RC_FILE" 2>/dev/null; then
                echo "export PATH=\$PATH:$DEST_DIR" >> "$RC_FILE"
                echo -e "${GREEN}✅ Added $DEST_DIR to PATH in $RC_FILE${NC}"
            fi
        fi
        export PATH="$PATH:$DEST_DIR"
    fi
fi

# Optional Xray-core installation or update
XRAY_BIN="$SHARE_BIN_DIR/xray"
EXISTING_XRAY_BIN=$(detect_xray_bin "$XRAY_BIN") || EXISTING_XRAY_BIN=""
CURRENT_XRAY_VER=""
if [ -n "$EXISTING_XRAY_BIN" ]; then
    CURRENT_XRAY_VER=$(get_xray_version "$EXISTING_XRAY_BIN") || CURRENT_XRAY_VER=""
fi

TARGET_XRAY_VER="${XRAY_VERSION#v}"
TARGET_XRAY_VER="${TARGET_XRAY_VER#V}"
SAME_XRAY_VER=false
if [ -n "$CURRENT_XRAY_VER" ] && [ "$CURRENT_XRAY_VER" = "$TARGET_XRAY_VER" ]; then
    SAME_XRAY_VER=true
fi

XRAY_PROMPT="Install Xray-core ($XRAY_VERSION)? [Y/n]: "
if [ -n "$EXISTING_XRAY_BIN" ]; then
    if [ "$SAME_XRAY_VER" = true ]; then
        XRAY_PROMPT="Xray-core is already at v$CURRENT_XRAY_VER ($EXISTING_XRAY_BIN). Reinstall / overwrite ($XRAY_VERSION)? [N/y]: "
    elif [ -n "$CURRENT_XRAY_VER" ]; then
        XRAY_PROMPT="Update Xray-core ($CURRENT_XRAY_VER -> $XRAY_VERSION)? [Y/n]: "
    else
        XRAY_PROMPT="Update existing Xray-core ($EXISTING_XRAY_BIN) to $XRAY_VERSION? [Y/n]: "
    fi
fi

XRAY_CHOICE=""
if [ -n "$INSTALL_XRAY" ]; then
    if [ "$INSTALL_XRAY" = true ]; then
        XRAY_CHOICE="y"
    else
        XRAY_CHOICE="n"
    fi
elif has_tty; then
    echo
    read -r -p "$XRAY_PROMPT" XRAY_CHOICE < /dev/tty || XRAY_CHOICE=""
elif [ -t 0 ]; then
    echo
    read -r -p "$XRAY_PROMPT" XRAY_CHOICE || XRAY_CHOICE=""
else
    if [ "$SAME_XRAY_VER" = true ] && [ "$ASSUME_YES" != true ]; then
        echo "ℹ️ Non-interactive shell detected; Xray-core is already at $XRAY_VERSION, skipping."
        XRAY_CHOICE="n"
    elif [ "$ASSUME_YES" = true ]; then
        XRAY_CHOICE="y"
    else
        echo "ℹ️ Non-interactive shell detected; skipped Xray-core installation prompt."
        XRAY_CHOICE="n"
    fi
fi

DO_INSTALL_XRAY=false
if [ "$SAME_XRAY_VER" = true ] && [ -z "$INSTALL_XRAY" ] && [ "$ASSUME_YES" != true ]; then
    case "$XRAY_CHOICE" in
        [Yy]*) DO_INSTALL_XRAY=true ;;
        *) DO_INSTALL_XRAY=false ;;
    esac
else
    case "$XRAY_CHOICE" in
        [Nn]*) DO_INSTALL_XRAY=false ;;
        *) DO_INSTALL_XRAY=true ;;
    esac
fi

if [ "$DO_INSTALL_XRAY" != true ]; then
    echo "Skipped Xray-core installation."
else
    if ! command -v unzip >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
        fail "Cannot extract Xray-core archive: neither 'unzip' nor 'python3' is available (install 'unzip' or use --without-xray)."
    fi
    echo -e "⬇️ Downloading Xray-core ${YELLOW}$XRAY_VERSION${NC} for $BIN_ARCH..."
    XRAY_ZIP="Xray-linux-$XRAY_ARCH.zip"
    XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$XRAY_ZIP"
    curl -fL --retry 3 --retry-delay 1 "$XRAY_URL" -o "$WORK_DIR/$XRAY_ZIP" || fail "Failed to download $XRAY_URL"
    curl -fL --retry 3 --retry-delay 1 "$XRAY_URL.dgst" -o "$WORK_DIR/$XRAY_ZIP.dgst" || fail "Failed to download $XRAY_URL.dgst"

    EXPECTED_XRAY_HASH=""
    if grep -qi -E 'SHA2-256|SHA256' "$WORK_DIR/$XRAY_ZIP.dgst" 2>/dev/null; then
        for word in $(grep -i -E 'SHA2-256|SHA256' "$WORK_DIR/$XRAY_ZIP.dgst" | tr -d '\r' | tr '=()' '   '); do
            if [ ${#word} -eq 64 ] && [[ "$word" =~ ^[0-9a-fA-F]+$ ]]; then
                EXPECTED_XRAY_HASH=$(echo "$word" | tr 'A-F' 'a-f')
                break
            fi
        done
    fi
    if [ -z "$EXPECTED_XRAY_HASH" ]; then
        for word in $(tr -d '\r' < "$WORK_DIR/$XRAY_ZIP.dgst" 2>/dev/null | tr '=()' '   '); do
            if [ ${#word} -eq 64 ] && [[ "$word" =~ ^[0-9a-fA-F]+$ ]]; then
                EXPECTED_XRAY_HASH=$(echo "$word" | tr 'A-F' 'a-f')
                break
            fi
        done
    fi
    [[ "$EXPECTED_XRAY_HASH" =~ ^[[:xdigit:]]{64}$ ]] || fail "Cannot extract valid SHA256 digest for $XRAY_ZIP"

    ACTUAL_XRAY_HASH=$(sha256sum "$WORK_DIR/$XRAY_ZIP" | awk '{print $1}')
    [ "$ACTUAL_XRAY_HASH" = "$EXPECTED_XRAY_HASH" ] || fail "Integrity check failed for $XRAY_ZIP (expected $EXPECTED_XRAY_HASH, got $ACTUAL_XRAY_HASH)"

    echo "📦 Extracting Xray-core into $SHARE_BIN_DIR..."
    mkdir -p "$SHARE_BIN_DIR"
    XRAY_TMP_DIR="$WORK_DIR/xray_extracted"
    mkdir -p "$XRAY_TMP_DIR"
    if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "$WORK_DIR/$XRAY_ZIP" "xray" "geoip.dat" "geosite.dat" -d "$XRAY_TMP_DIR"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import zipfile, sys; z=zipfile.ZipFile(sys.argv[1]); [z.extract(m, sys.argv[2]) for m in z.namelist() if m in ['xray', 'geoip.dat', 'geosite.dat']]" "$WORK_DIR/$XRAY_ZIP" "$XRAY_TMP_DIR"
    else
        fail "Neither unzip nor python3 is available to extract Xray-core."
    fi
    chmod 0755 "$XRAY_TMP_DIR/xray"
    [ -f "$XRAY_TMP_DIR/geoip.dat" ] && chmod 0644 "$XRAY_TMP_DIR/geoip.dat" || true
    [ -f "$XRAY_TMP_DIR/geosite.dat" ] && chmod 0644 "$XRAY_TMP_DIR/geosite.dat" || true

    # Atomic replacement: rename(2) replaces the directory entry without opening the running binary for writing, preventing ETXTBSY (Text file busy).
    mv -f "$XRAY_TMP_DIR/xray" "$SHARE_BIN_DIR/xray"
    [ -f "$XRAY_TMP_DIR/geoip.dat" ] && mv -f "$XRAY_TMP_DIR/geoip.dat" "$SHARE_BIN_DIR/geoip.dat" || true
    [ -f "$XRAY_TMP_DIR/geosite.dat" ] && mv -f "$XRAY_TMP_DIR/geosite.dat" "$SHARE_BIN_DIR/geosite.dat" || true
    echo -e "${GREEN}✅ Xray-core ($XRAY_VERSION) installed to: $SHARE_BIN_DIR/xray${NC}"
fi

if [ "$SKIP_PROXYA" = true ] && [ "$DO_INSTALL_XRAY" != true ]; then
    echo -e "\n${GREEN}✨ Already up to date.${NC}"
else
    echo -e "\n${GREEN}✨ Installation successful.${NC}"
    echo "Run 'xray-proxya init' to get started. Existing services keep their current binary until restarted."
fi

# Ask whether to configure shell completion and refresh environment profile.
# This prompt is explicitly interactive and deliberately unaffected by any -y/-n flags passed to the installer.
COMPLETION_CHOICE=""
if has_tty; then
    echo
    read -r -p "Configure shell completion and refresh environment profile? [Y/n]: " COMPLETION_CHOICE < /dev/tty || COMPLETION_CHOICE=""
elif [ -t 0 ]; then
    echo
    read -r -p "Configure shell completion and refresh environment profile? [Y/n]: " COMPLETION_CHOICE || COMPLETION_CHOICE=""
else
    echo "ℹ️ Non-interactive shell detected; skipped completion configuration prompt."
    COMPLETION_CHOICE="n"
fi

case "$COMPLETION_CHOICE" in
    [Nn]*)
        echo "Skipped shell completion configuration."
        ;;
    *)
        if [ -x "$DEST_BIN" ]; then
            if "$DEST_BIN" doctor completion install; then
                [ -f "$RC_FILE" ] && . "$RC_FILE" 2>/dev/null || true
                echo -e "${GREEN}🔄 Shell profile updated. To activate completion and refresh your current session, run:${NC}"
                echo -e "   ${YELLOW}source $RC_FILE${NC}  (or open a new terminal)"
            fi
        fi
        ;;
esac
