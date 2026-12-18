#!/bin/bash
# For an administrator on the future dedicated Ubuntu node, never called by ./lab.
set -euo pipefail
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(dpkg --print-architecture) == amd64 ]] || { echo 'Ubuntu 24.04 amd64 required'; exit 2; }
packages=(python3 python3-cryptography iproute2 iputils-ping openssl libssl3t64 libgcc-s1 ethtool sysstat procps util-linux tcpdump tar coreutils openssh-client)
if [[ ${1:-} == --perf ]];then packages+=("linux-tools-$(uname -r)");shift;fi
if [[ ${1:-} == --install ]];then
  [[ $EUID = 0 ]] || exit 3
  apt-get update
fi
for k in "${packages[@]}"; do
  v=$(LC_ALL=C apt-cache policy "$k" |awk '/Candidate:/{print $2}')
  [[ $v && $v != '(none)' ]] || { echo "No APT candidate for $k";exit 4; }
  printf '%s=%s\n' "$k" "$v"
  pins+=("$k=$v")
done
apt-get -s install --no-install-recommends "${pins[@]}"
if [[ ${1:-} == --install ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pins[@]}"
  dpkg-query -W "${packages[@]}"
  ip -V; openssl version; ethtool --version; sar -V
fi
