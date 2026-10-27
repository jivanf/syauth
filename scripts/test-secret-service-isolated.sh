#!/bin/sh
# Synthetic storage test only; never use the desktop session bus.
set -eu
if [ "${1:-}" != --private-session ]; then
    command -v dbus-run-session >/dev/null
    command -v gnome-keyring-daemon >/dev/null
    command -v gdbus >/dev/null
    review_root=$(mktemp -d /tmp/syauth-storage-test.XXXXXX)
    export XDG_DATA_HOME="$review_root/data"
    export XDG_CONFIG_HOME="$review_root/config"
    export XDG_RUNTIME_DIR="$review_root/runtime"
    export SYAUTH_TEST_ORIGINAL_BUS="${DBUS_SESSION_BUS_ADDRESS:-}"
    mkdir -m 700 "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR"
    unset GNOME_KEYRING_CONTROL GNOME_KEYRING_PID SSH_AUTH_SOCK DISPLAY WAYLAND_DISPLAY
    exec timeout 120 dbus-run-session -- sh "$0" --private-session
fi
test -n "${DBUS_SESSION_BUS_ADDRESS:-}"
test "$DBUS_SESSION_BUS_ADDRESS" != "${SYAUTH_TEST_ORIGINAL_BUS:-}"
case "${XDG_RUNTIME_DIR:-}" in /tmp/syauth-storage-test.*/runtime) ;; *) exit 1 ;; esac
gnome-keyring-daemon --foreground --components=secrets --control-directory="$XDG_RUNTIME_DIR/keyring" >/dev/null 2>&1 &
storage_test_daemon=$!
trap 'kill "$storage_test_daemon" 2>/dev/null || true; wait "$storage_test_daemon" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5; do
    if gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.NameHasOwner org.freedesktop.secrets | grep -q true; then
        gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets --method org.freedesktop.Secret.Service.SetAlias default /org/freedesktop/secrets/collection/session >/dev/null
        cargo test -p syauth-core --test secret_service_linux -- --ignored --exact encrypted_session_roundtrip_replace_remove
        exit 0
    fi
    test "$attempt" -lt 5 || exit 1
    sleep 1
done
exit 1
