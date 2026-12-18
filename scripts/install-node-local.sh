#!/usr/bin/env bash
# Ставит Node 22 LTS в ~/.local (без sudo) и делает симлинк ~/.local/node-current.
#
# Зачем не системный пакет: правка `/usr/local/bin` требует root, а сломанный
# симлинк там как раз и есть источник проблемы. Домашняя установка
# воспроизводима, проверяется по SHA-256 и не трогает систему.
#
#   scripts/install-node-local.sh          # поставить/обновить
#   scripts/install-node-local.sh --print  # только показать, что будет скачано
set -euo pipefail

channel="latest-v22.x"
arch="$(uname -m)"
case "$arch" in
  x86_64) node_arch="x64" ;;
  arm64)  node_arch="arm64" ;;
  *) echo "неизвестная архитектура: $arch" >&2; exit 1 ;;
esac
case "$(uname -s)" in
  Darwin) os="darwin" ;;
  Linux)  os="linux" ;;
  *) echo "неизвестная ОС: $(uname -s)" >&2; exit 1 ;;
esac

sha_sums="$(curl -fsSL "https://nodejs.org/dist/$channel/SHASUMS256.txt")"
tarball="$(printf '%s\n' "$sha_sums" | grep -E "node-v[0-9.]+-$os-$node_arch\.tar\.gz$" | head -n1 | awk '{print $2}')"
expected="$(printf '%s\n' "$sha_sums" | grep -E "node-v[0-9.]+-$os-$node_arch\.tar\.gz$" | head -n1 | awk '{print $1}')"
[ -n "$tarball" ] || { echo "не нашёл сборку $os-$node_arch в SHASUMS256.txt" >&2; exit 1; }

echo "сборка: $tarball"
echo "sha256: $expected"
if [ "${1:-}" = "--print" ]; then exit 0; fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://nodejs.org/dist/$channel/$tarball" -o "$tmp/$tarball"
echo "$expected  $tmp/$tarball" | shasum -a 256 -c -

mkdir -p "$HOME/.local"
tar -xzf "$tmp/$tarball" -C "$HOME/.local"
version_dir="${tarball%.tar.gz}"
ln -sfn "$HOME/.local/$version_dir" "$HOME/.local/node-current"

"$HOME/.local/node-current/bin/node" --version

# Симлинки в ~/.local/bin: на типичной машине этот каталог уже первый в PATH,
# поэтому `node`/`npm`/`npx` начинают работать без правки ~/.zshrc и без sudo
# (сломанный /usr/local/bin/node остаётся как есть).
mkdir -p "$HOME/.local/bin"
ln -sfn "$HOME/.local/node-current/bin/node" "$HOME/.local/bin/node"
ln -sfn "$HOME/.local/node-current/bin/npm" "$HOME/.local/bin/npm"
ln -sfn "$HOME/.local/node-current/bin/npx" "$HOME/.local/bin/npx"
export PATH="$HOME/.local/bin:$PATH"
npm --version

case ":$PATH:" in
  *":$HOME/.local/bin:"*)
    echo
    echo "node готов: $(command -v node) ($(node -v))"
    ;;
  *)
    echo
    echo "~/.local/bin нет в PATH — добавьте в ~/.zshrc:"
    echo '  export PATH="$HOME/.local/bin:$PATH"'
    ;;
esac

cat <<'EOF'

Готово. Если на машине несколько node — используйте scripts/node-bin.sh:
он ищет рабочий бинарь и не верит битым симлинкам.
EOF
