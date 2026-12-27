#!/bin/sh

# python3 -m venv venv
# source .venv/bin/activate

usage()
{
	cat <<EOF
Usage: $0 [--mysql]

  --mysql  Also install and start a MySQL server
EOF
}

# The tests connect with the credentials of test/database.py: no password, the
# server listens on 127.0.0.1 only. ALTER: a user of before had one
mysql_create_user()
{
	cat <<'EOF'
CREATE USER IF NOT EXISTS 'gbtcp'@'127.0.0.1';
ALTER USER 'gbtcp'@'127.0.0.1' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON `gbtcp%`.* TO 'gbtcp'@'127.0.0.1';
EOF
}

mysql=
while [ $# -gt 0 ]; do
	case $1 in
	--mysql)
		mysql=1
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 1
		;;
	esac
	shift
done

id="unknown"
version_id="0"

os=$(uname -s)
case $os in
FreeBSD)
	id=freebsd
	;;
Linux)
	if [ -f /etc/os-release ]; then
		. /etc/os-release
		id=$ID
		version_id=$VERSION_ID
	else
		exit 1
	fi
	;;
esac

case $id in
ubuntu)
	export DEBIAN_FRONTEND=noninteractive

	# scripts/netmap_build.py gets the kernel sources with 'apt-get source':
	# enable the source repositories. 24.04: deb822 ubuntu.sources, before:
	# deb-src commented out in sources.list
	if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
		sudo sed -i 's/^Types: deb$/Types: deb deb-src/' \
			/etc/apt/sources.list.d/ubuntu.sources
	else
		sudo sed -i 's/^# *deb-src /deb-src /' /etc/apt/sources.list
	fi
	sudo -E apt update

	sudo -E apt install -y meson
	sudo -E apt install -y pkg-config
	sudo -E apt install -y pip
	sudo -E apt install -y libprotobuf-c-dev
	sudo -E apt install -y protobuf-c-compiler
	sudo -E apt install -y protobuf-compiler
	sudo -E apt install -y libreadline-dev

	# XDP: libbpf, and xdp/xsk.h (bpf/xsk.h is gone since libbpf 1.0)
	sudo -E apt install -y libbpf-dev
	sudo -E apt install -y libxdp-dev

	# Unit tests (meson.build requires cmocka)
	sudo -E apt install -y libcmocka-dev

	# netmap isn't packaged: scripts/netmap_build.py builds it. It needs the
	# headers of the running kernel, and dpkg-dev for 'apt-get source'
	sudo -E apt install -y git make gcc wget dpkg-dev
	sudo -E apt install -y linux-headers-$(uname -r)

	# For test only
	sudo -E apt install -y nginx

	if [ -n "$mysql" ]; then
		sudo -E apt install -y mysql-server
		sudo systemctl enable --now mysql
		# root logs in with auth_socket, as the root of the system
		mysql_create_user | sudo mysql || exit 1
	fi
	;;

freebsd)
	export ASSUME_ALWAYS_YES=yes
	pkg install pkgconf
	pkg install meson
	pkg install ninja
	pkg install gmake
	pkg install protobuf
	pkg install protobuf-c
	pkg install readline
	pkg install cmocka

	# For test only
	pkg install pkt-gen # netmap's tester, test_l2fwd_e2e.py
	pkg install python3
	py=py$(python3 -c 'import sys; print("%d%d" % sys.version_info[:2])')
	pkg install $py-pip
	pkg install $py-google-api-python-client
	# pip builds grpcio-tools from the sources, which fails on 15 (libc++'s
	# isascii): the package, with the protobuf it matches. pip finds them in
	# a venv with --system-site-packages
	pkg install $py-protobuf
	pkg install $py-grpcio-tools
	# scripts/plot.py: pip would build Pillow, which fails here
	pkg install $py-matplotlib
	pkg install nginx

	if [ -n "$mysql" ]; then
		pkg install mysql80-server
		sysrc mysql_enable=YES
		service mysql-server start
		# The port initializes the server with a root without password
		mysql_create_user | mysql -u root || exit 1
	fi
	;;
esac

# Installs into the active venv.
# The build generates *_pb2.py with grpcio-tools' protoc, not the system one:
# it matches the protobuf runtime that grpcio-tools pulls in
pip install protobuf
pip install grpcio-tools

# For test only
pip install psutil
pip install singleton
pip install numpy
pip install GitPython
pip install parameterized
pip install mysql-connector-python
pip install scapy
pip install getmac
# scripts/plot.py. FreeBSD's is a package, see above
if [ "$id" != freebsd ]; then
	pip install matplotlib
fi
