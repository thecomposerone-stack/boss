#!/data/data/com.termux/files/usr/bin/bash
set -eu
cd "$(dirname "$0")"
MODEL="${QWEN_MODEL_PATH:-$HOME/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf}"
export LLM_URL="http://127.0.0.1:8080/v1/chat/completions"
ready() { python3 -c 'import boss_simple,sys; sys.exit(not boss_simple.server_ready())'; }
mkdir -p "$HOME/.boss"
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true

if ! ready; then
  [ -f "$MODEL" ] || { echo "النموذج ما موجود: $MODEL  (شغّل install.sh)"; exit 1; }
  echo "تشغيل النموذج..."
  nohup llama-server -m "$MODEL" --host 127.0.0.1 --port 8080 -c 4096 \
    -t "${QWEN_THREADS:-4}" -b 256 > "$HOME/.boss/llama.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 90); do
    ready && break
    kill -0 "$pid" 2>/dev/null || { echo "النموذج وقف:"; tail -n 20 "$HOME/.boss/llama.log"; exit 1; }
    sleep 2
  done
  ready || { echo "النموذج ما جهز. راجع ~/.boss/llama.log"; exit 1; }
fi
echo "النموذج جاهز."
exec python3 boss_web.py --open
