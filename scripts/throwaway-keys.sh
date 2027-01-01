#!/usr/bin/env bash
# Makes the keys image/build.sh takes, in memory, and prints their directory: for an ISO to
# compare or to test, never one to give away.
set -euo pipefail

keys=$(mktemp -d -p /dev/shm)
# The image builder reads only PKCS #1 keys.
openssl genrsa -traditional -out "$keys/uki-signing-key.pem" 4096
openssl req -x509 -days 1 -subj '/CN=throwaway' -key "$keys/uki-signing-key.pem" -out "$keys/uki-signing-cert.pem"
openssl genrsa -traditional -out "$keys/pcr-signing-key.pem" 2048
echo "$keys"
