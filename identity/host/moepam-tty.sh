# Source from the system login profile for POSIX-compatible shells.
# The markers are diagnostics only: never use them for authorization.
case $- in *i*) ;; *) return 0 ;; esac
[ -t 0 ] && [ -t 1 ] && [ -n "${SSH_TTY:-}" ] && [ "${MOEPAM_SESSION:-}" = ready ] || return 0

# Each endpoint result is allowlisted; only a bounded decimal can be printed.
# No eval, network, filesystem lookup, daemon, or external process.
_moepam_render() {
    case $2 in *:*:*:*) ;; *) return 1 ;; esac
    _moe_a=${2%%:*}; _moe_rest=${2#*:}
    _moe_b=${_moe_rest%%:*}; _moe_rest=${_moe_rest#*:}
    _moe_c=${_moe_rest%%:*}; _moe_ms=${_moe_rest#*:}
    case $_moe_ms in ''|*[!0123456789]*|???????*) return 1 ;; esac
    _moe_endpoint=primary
    case $_moe_a in
        reply) [ "$_moe_b:$_moe_c" = '-:-' ] || return 1 ;;
        502|503|504|timeout|network)
            case $_moe_b in
                reply) [ "$_moe_c" = '-' ] || return 1; _moe_endpoint=backup1 ;;
                502|503|504|timeout|network) [ "$_moe_c" = reply ] || return 1; _moe_endpoint=backup2 ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
    if [ "$_moe_endpoint" != primary ]; then
        printf '[MoePAM] %s: primary %s; trying backup 1\n' "$1" "$_moe_a"
    fi
    if [ "$_moe_endpoint" = backup2 ]; then
        printf '[MoePAM] %s: backup 1 %s; trying backup 2\n' "$1" "$_moe_b"
    fi
    printf '[MoePAM] %s: OK (%s, %s ms)\n' "$1" "$_moe_endpoint" "$_moe_ms"
}
if _moepam_render authorization "${MOEPAM_ACCOUNT:-}" >/dev/null; then
    _moepam_render authentication "${MOEPAM_AUTH:-}" || :
    _moepam_render authorization "$MOEPAM_ACCOUNT"
    printf '%s\n' '[MoePAM] session: home setup passed; shell ready'
fi
unset _moe_a _moe_b _moe_c _moe_ms _moe_rest _moe_endpoint MOEPAM_AUTH MOEPAM_ACCOUNT MOEPAM_SESSION
unset -f _moepam_render
