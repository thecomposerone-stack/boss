#!/usr/bin/env python3
"""Direct one-file generation for tiny local models: no JSON plan, no tool protocol.

Talks to llama-server /completion with a hand-built ChatML prompt, so a wrong chat
template cannot break it, and pre-fills the opening code fence so the model has to
continue with code instead of explaining or refusing.
"""
import json
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import boss

FILENAMES = {"python": "main.py", "web": "index.html", "bash": "main.sh"}
_FENCE = {"python": "python", "web": "html", "bash": "bash"}
_SYSTEM = {
    "python": "You write one complete Python 3 script using only the standard library. Output code only.",
    "web": "You write one complete HTML page with inline CSS and JavaScript, mobile friendly, "
           "no external libraries. Output code only.",
    "bash": "You write one complete bash script for Termux. Output code only.",
}
MAX_NEW = boss._env_int("BOSS_SIMPLE_TOKENS", 2048, 256, 4096)


def _base():
    u = urlsplit(boss.URL)
    boss._validate_llm_url(boss.URL)
    return f"{u.scheme}://{u.netloc}"


def server_ready():
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), boss._NoRedirectHandler())
        with opener.open(_base() + "/health", timeout=4) as r:
            return r.status == 200
    except (OSError, RuntimeError):
        return False


def _prompt(system, user, fence):
    clean = lambda t: re.sub(r"<\|[a-z_]+\|>", "", t)
    return (f"<|im_start|>system\n{system}<|im_end|>\n"
            f"<|im_start|>user\n{clean(user)}<|im_end|>\n"
            f"<|im_start|>assistant\n```{fence}\n")


def complete(prompt, temperature):
    body = json.dumps({
        "prompt": prompt, "n_predict": MAX_NEW, "temperature": temperature,
        "stop": ["\n```", "<|im_end|>", "<|endoftext|>"], "cache_prompt": True,
    }).encode("utf-8")
    try:
        data = json.loads(boss.via_urllib(_base() + "/completion", body))
    except urllib.error.HTTPError as e:
        detail = boss.redact_secrets(e.read(300).decode(errors="replace"))
        raise RuntimeError(f"خادم النموذج رد بخطأ {e.code}: {detail}")
    except OSError as e:
        raise RuntimeError(f"ما قدرت أصل لخادم النموذج. شغّل start.sh ({e})")
    cut = data.get("stop_type") == "limit" or bool(data.get("stopped_limit"))
    return data.get("content", ""), cut


def check(code, kind):
    """Static checks only; generated code is never executed here."""
    if len(code.strip()) < 30:
        return "الرد قصير جداً"
    if kind == "python":
        try:
            compile(code, "main.py", "exec")
        except (SyntaxError, ValueError) as e:
            return f"{type(e).__name__}: {e}"
        if all(not l.strip() or l.strip().startswith("#") for l in code.splitlines()):
            return "الملف تعليقات فقط بدون كود"
    elif kind == "web":
        if "</html>" not in code.lower():
            return "the HTML page is incomplete (missing </html>)"
        if code.lower().count("<script") != code.lower().count("</script>"):
            return "unclosed <script> tag"
    elif kind == "bash" and shutil.which("bash"):
        p = subprocess.run(["bash", "-n"], input=code, text=True, capture_output=True, timeout=10)
        if p.returncode:
            return p.stderr.strip()[:300]
    return ""


def generate(request, kind="python", previous="", log=lambda *_: None):
    if kind not in FILENAMES:
        raise ValueError("نوع غير معروف")
    request = request.strip()
    if not request:
        raise ValueError("اكتب طلبك أولاً")
    user = request
    if previous.strip():
        user = f"Current code:\n{previous[:5000]}\n\nChange it as follows and return the full file:\n{request}"
    code, error = "", ""
    for attempt in range(3):
        log(f"محاولة {attempt + 1}/3 ... (ممكن تاخد دقائق على التلفون)")
        ask = user
        if error:
            ask = f"{user}\n\nYour last attempt failed with: {error}\nWrite a shorter, complete, correct version."
        out, cut = complete(_prompt(_SYSTEM[kind], ask, _FENCE[kind]), 0.2 + 0.2 * attempt)
        code = out.rstrip() + "\n"
        error = check(code, kind)
        if cut:
            error = "الرد انقطع لطوله: قسّم الطلب لأجزاء أصغر"
        if not error:
            break
        log("⚠️ " + error)
    return {"ok": not error, "error": error, "code": code}
