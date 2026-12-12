#!/bin/sh
# Run from a Segel source checkout. All Git operations use disposable repos.
set -eu
umask 077
here=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
tmp=$(mktemp -d /tmp/segel-demo.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

mkdir "$tmp/bin" "$tmp/home" "$tmp/sample" "$tmp/fresh"
(cd "$here/.." && go build -o "$tmp/bin/segel" ./cmd/segel)
for file in .gitattributes .gitignore .segel.toml .env.example .env.dev.segel; do
    cp "$here/$file" "$tmp/sample/"
done

# Leave personal identities, Git settings and application variables behind.
cd "$tmp"
env -i HOME="$tmp/home" PATH="$tmp/bin:$PATH" GIT_CONFIG_NOSYSTEM=1 sh -eu <<'DEMO'
echo '1. Check the published sample without a private key'
cd sample
git init -q --template=
git add .gitattributes .gitignore .segel.toml .env.example .env.dev.segel
segel recipient list
segel check --staged

echo '2. Seal the same fictional data with fresh keys'
cd ../fresh
git init -q --template=
git config user.name Demo
git config user.email demo@example.invalid
segel keygen -o ../demo.key >/dev/null
segel keygen -o ../backup.key >/dev/null
segel -i ../demo.key init --name demo --envs dev --no-hook
git add .gitattributes .gitignore .segel.toml
git commit -qm 'Initialize demo'
segel -i ../demo.key --yes recipient add demo-backup "$(cat ../backup.pub)" --role recovery --env dev
printf '%s\n' 'DEMO_GREETING="Hello from Segel!"' 'DEMO_API_TOKEN=fictional-demo-value' > .env.dev
segel -i ../demo.key seal .env.dev -e dev --rm
cp ../sample/.env.example .
segel -i ../demo.key env check-keys -e dev --strict
git add .segel.toml .env.dev.segel .env.example
segel check --staged
git commit -qm 'Seal the demo environment'

echo '3. Give the command only the greeting'
segel -i ../demo.key run -e dev --inject DEMO_GREETING -- sh -ec '
    test "$DEMO_GREETING" = "Hello from Segel!"
    test -z "${DEMO_API_TOKEN+x}"
    printf "%s\n" "$DEMO_GREETING"
'

echo '4. Verify the new commit with the backup key'
segel -i ../backup.key check --recovery -e dev
DEMO
