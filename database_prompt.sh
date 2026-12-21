# Questions about an external PostgreSQL server, shared by install.sh and
# stratumctl move-database. Sourced, not run. The caller defines say and fail.

prompt() { # prompt VAR "Question" [default]
    printf '%s ' "$2" >/dev/tty
    IFS= read -r "$1" </dev/tty || fail "No answer"
    eval "[ -n \"\$$1\" ] || $1=\${3:-}"
}
prompt_secret() {
    printf '%s ' "$2" >/dev/tty
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r "$1" </dev/tty || true
    stty echo </dev/tty 2>/dev/null || true
    printf '\n' >/dev/tty
}
# Every byte as %XX, so any password is safe in a URL and in .env.
percent() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n' | sed 's/../%&/g'; }

# Sets database_url, and database_ca to a PEM file or nothing.
ask_database() {
    database_ca=
    say "Use an empty database and a user that owns it. To create them on the server:"
    say "  CREATE ROLE stratum LOGIN PASSWORD 'choose-one';"
    say "  CREATE DATABASE stratum OWNER stratum;"
    say "On a Patroni cluster, install-database.sh does this for you (docs/database.md)."
    while :; do
        prompt db_host "Server name or IP address (or the virtual IP of a cluster):"
        case $db_host in
            '') continue ;;
            localhost|127.*) say "Containers cannot reach the server as $db_host. Use its network address." ;;
            *[!A-Za-z0-9.-]*) say "Enter only the name or IPv4 address, without a port or https://." ;;
            *) break ;;
        esac
    done
    while :; do
        prompt db_port "Port (Enter for 5432):" 5432
        case $db_port in *[!0-9]*|??????*) say "Enter a number." ;; *) break ;; esac
    done
    while :; do
        prompt db_name "Database (Enter for stratum):" stratum
        case $db_name in *[!A-Za-z0-9_.-]*) say "Use letters, digits, _ . and -." ;; *) break ;; esac
    done
    while :; do
        prompt db_user "User (Enter for stratum):" stratum
        case $db_user in *[!A-Za-z0-9_.-]*) say "Use letters, digits, _ . and -." ;; *) break ;; esac
    done
    prompt_secret db_password "Password (hidden):"
    say "The connection is always encrypted. To also verify the server's certificate, give"
    say "the CA certificate that signed it."
    while :; do
        prompt database_ca "CA certificate file (Enter to skip verification):"
        [ -n "$database_ca" ] || break
        if [ -r "$database_ca" ] && grep -q 'BEGIN CERTIFICATE' "$database_ca"; then break; fi
        say "$database_ca is not a readable PEM certificate."
    done
    database_url="postgresql+psycopg://$db_user:$(percent "$db_password")@$db_host:$db_port/$db_name?sslmode=require"
    [ -z "$database_ca" ] || database_url=${database_url%require}verify-full
    db_password=
}
