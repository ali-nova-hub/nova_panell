# ✦ Nova Panel

پنل ساخت کانفیگ VLESS/WS با ساب‌لینک، مدیریت حجم و انقضا، و تم تیره.
Config & subscription panel (VLESS over WebSocket) — single Node.js process, no Xray needed.

## دیپلوی روی Railway

1. بالای همین صفحه روی **Fork** بزن.
2. توی Railway: **New Project → Deploy from GitHub repo** و ریپوی فورک‌شده رو انتخاب کن.
3. **Settings → Networking → Generate Domain** رو بزن.
4. آدرس رو باز کن و با `admin` / `admin` وارد شو، بعد رمز رو از تنظیمات عوض کن.

> برای اینکه با هر دیپلوی دوباره دیتا پاک نشه: توی **Settings → Volumes** یه Volume با mount path برابر `/data` بساز و توی Variables مقدار `DATA_DIR=/data` رو بذار.

## متغیرها (اختیاری)

| متغیر | توضیح | پیش‌فرض |
|---|---|---|
| `PORT` | پورت سرویس | `8080` |
| `DATA_DIR` | مسیر ذخیره دیتا | `./data` |
| `ADMIN_USER` | یوزر ادمین (فقط اولین اجرا) | `admin` |
| `ADMIN_PASS` | رمز ادمین (فقط اولین اجرا) | `admin` |

## اجرای محلی

```bash
npm install
npm start
```
