#!/bin/sh
# Start or stop a software TPM on localhost for development.
# Usage: scripts/swtpm.sh start|stop|status|wipe
set -eu

port=${SWTPM_PORT:-2321}
dir=${SWTPM_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.cache/swtpm}
pidfile=$dir/pid

# swtpm reads TPM_PATH as a state directory, which is not what we mean by it.
unset TPM_PATH

running() { [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; }

case ${1:-} in
start)
	if running; then
		echo "swtpm already running" >&2
	else
		mkdir -p "$dir/state"
		swtpm socket --tpm2 --daemon \
			--tpmstate "dir=$dir/state" \
			--server "type=tcp,port=$port,bindaddr=127.0.0.1" \
			--flags not-need-init,startup-clear \
			--log "file=$dir/log" --pid "file=$pidfile"
	fi
	echo "export TPM_PATH=tcp:127.0.0.1:$port"
	;;
stop)
	if running; then
		pid=$(cat "$pidfile")
		kill "$pid"
		while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
	fi
	rm -f "$pidfile"
	;;
status)
	if running; then echo running; else echo stopped; exit 1; fi
	;;
wipe)
	"$0" stop
	rm -rf "$dir"
	;;
*)
	echo "usage: $0 start|stop|status|wipe" >&2
	exit 2
	;;
esac
