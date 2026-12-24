#!/data/data/com.termux/files/usr/bin/bash
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/boss"
MODEL="$HOME/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf"

echo "== 1) الحزم"
pkg update -y
pkg install -y python llama-cpp

echo "== 2) نسخ الوكيل"
mkdir -p "$DEST" "$HOME/models" "$HOME/projects"
[ "$SRC" = "$DEST" ] || cp -r "$SRC"/. "$DEST"/

echo "== 3) النموذج"
if [ ! -f "$MODEL" ]; then
  found="$(find "$HOME/storage/downloads" "$HOME/models" -iname '*coder*1.5b*instruct*.gguf' 2>/dev/null | head -n 1 || true)"
  if [ -n "$found" ]; then
    echo "لقيت: $found"
    cp "$found" "$MODEL"
  else
    echo "ما لقيت ملف Instruct. ح أنزله (حوالي 1 جيجا)..."
    pkg install -y curl
    curl -L --fail -C - -o "$MODEL.part" \
      "https://huggingface.co/bartowski/Qwen2.5-Coder-1.5B-Instruct-GGUF/resolve/main/Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf"
    mv "$MODEL.part" "$MODEL"
  fi
fi

echo "== 4) اختبار"
cd "$DEST" && python3 selftest.py
echo
echo "تم التثبيت. للتشغيل:  bash ~/boss/start.sh"
