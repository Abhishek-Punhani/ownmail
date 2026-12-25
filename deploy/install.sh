#!/bin/sh
# Runs on the server as root, from the folder that "ownmail launch" sent. It can run again.
set -eu
umask 077
home=/srv/ownmail
id ownmail >/dev/null 2>&1 || useradd --system --home-dir $home --shell /usr/sbin/nologin ownmail
install -d -m 700 -o ownmail -g ownmail $home $home/data
# Mail that is here already is never touched. The settings come last: they start the server.
if [ -d data ] && [ ! -e $home/data/settings.json ]; then
	if [ -e $home/data/vault.json ] && ! cmp -s data/vault.json $home/data/vault.json; then
		echo "there is another vault on the server; nothing was changed" >&2
		exit 1
	fi
	mv data/settings.json settings.last
	cp -R data/. $home/data/
	chown -R ownmail:ownmail $home/data
	install -m 600 -o ownmail -g ownmail settings.last $home/data/settings.new
	sync
	mv $home/data/settings.new $home/data/settings.json
fi
install -m 755 ownmail /usr/local/bin/ownmail.new
mv /usr/local/bin/ownmail.new /usr/local/bin/ownmail
# The gate in front of the mailbox page runs as another user. Each side gets its own key.
id ownmail-gate >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ownmail-gate
if [ ! -e /etc/ownmail/gate/gate.key ]; then
	rm -rf /etc/ownmail/new
	install -d -m 755 /etc/ownmail
	install -d -m 700 /etc/ownmail/new
	/usr/local/bin/ownmail gate pair /etc/ownmail/new/core /etc/ownmail/new/gate >/dev/null
	chown -R ownmail:ownmail /etc/ownmail/new/core
	chown -R ownmail-gate:ownmail-gate /etc/ownmail/new/gate
	rm -rf /etc/ownmail/core
	mv /etc/ownmail/new/core /etc/ownmail/core
	mv /etc/ownmail/new/gate /etc/ownmail/gate # last: it marks the pair as complete
	rmdir /etc/ownmail/new
fi
install -m 644 ownmail.service ownmail-gate.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ownmail ownmail-gate >/dev/null 2>&1
systemctl restart ownmail ownmail-gate
# The first key of this server came through the cloud, so others may have seen it. The new one
# was made here, and its public half has reached the owner already.
if [ -e /etc/ssh/ownmail_next ]; then
	mv /etc/ssh/ownmail_next /etc/ssh/ssh_host_ed25519_key
	mv /etc/ssh/ownmail_next.pub /etc/ssh/ssh_host_ed25519_key.pub
	systemctl try-reload-or-restart ssh 2>/dev/null || true
fi
for _ in 1 2 3 4 5 6 7 8 9 10; do
	sleep 1
	if systemctl is-active --quiet ownmail && systemctl is-active --quiet ownmail-gate; then
		echo installed
		exit 0
	fi
done
journalctl -u ownmail -u ownmail-gate -n 20 --no-pager >&2
exit 1
