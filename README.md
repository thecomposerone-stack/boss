# BOSS 0.9

وكيل برمجة خفيف لـ Qwen2.5-Coder 1.5B على Termux، مع واجهة ويب. بايثون فقط بدون مكتبات خارجية.

## التثبيت
```
pkg update && pkg install -y git
git clone <رابط المستودع> ~/boss
bash ~/boss/install.sh
```
المستودع خاص، فـ git ح يطلب تسجيل دخول (`pkg install gh && gh auth login`).

## التشغيل
```
bash ~/boss/start.sh
```
افتح الرابط كامل من Termux. الملفات بتتحفظ في `~/projects/web`.

## الاختبار
```
python3 selftest.py
```
