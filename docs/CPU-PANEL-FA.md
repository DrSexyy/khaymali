# بهینه‌سازی مصرف CPU/منابع، پنل مانیتورینگ و پورت داینامیک — v0.23.1

این سند تغییرات این شاخه را روی کد v0.23.0 خلاصه می‌کند. همه تغییرات **backport و merge شده روی کد واقعی v0.23.0** هستند (شاخه از `origin/main` با کامیت `af83cfd` ادغام شده است).

---

## ۱. فیکس ارور کامپایل (E0308)

```
error[E0308]: mismatched types
   --> src/control.rs:530:59
530 | ...urn deny_mutate(method); }
```

**علت:** `deny_mutate` امضای `fn deny_mutate(method: &str) -> String` دارد ولی در آرم `pool.drain | pool.undrain` با `String` صدا زده می‌شد.

**فیکس:** `deny_mutate(&method)` (قرض گرفتن با `&`). در کد فعلی این فراخوانی در `src/control.rs:542` است و اصلاح شده. بقیه ۱۳ فراخوانی `deny_mutate` هم بررسی شد — همه با literal یا `&method` صحیح‌اند.

## ۲. چرا CPU کرش می‌کرد؟ (ریشه‌های مصرف بیش از حد پردازنده)

| # | ریشه | فیکس |
|---|------|------|
| ۱ | **Accept loop اصلی Exit با `res?`** — یک خطای موقت accept (مثل EMFILE وسط قطعی) کل پروسه Exit را می‌کشت → قطع کامل تانل | `match res` + `accept_error_pause` + ادامه حلقه (`src/exit.rs`) |
| ۲ | **Dial storm**: وقتی Exit در دسترس نبود، هر کلاینت SOCKS خودش یک handshake می‌زد (×۲ hedged) → صدها TCP+Camo+Noise موازی | گیت سراسری `DIAL_GATE` (۱۶ dial هم‌زمان) فقط روی مسیر burst (`src/entry.rs`) |
| ۳ | **burst_sem=256** — صدها dialer پارک‌شده | کاهش به ۶۴ |
| ۴ | **backoff باگ‌دار dialer**: خروجی jitter‌دار به عنوان base ذخیره می‌شد و انحراف ±۲۰٪ هر دور ترکیب می‌شد | base با `(backoff*2).clamp(min,max)` قطعی می‌شود؛ jitter فقط برای sleep |
| ۵ | **۸ حلقه accept بدون backoff** (spin با 100% CPU روی خطای accept) در control/stats/entry/exit/rescue | همه روی `crate::util::accept_error_pause` استاندارد شدند |
| ۶ | **ktunnel/udp accept با `break`** — یک خطا، مرگ بی‌صدد listener | backoff + ادامه |
| ۷ | **Bound stream بدون idle timeout** — peer گیرکرده یک worker Bridge + یک کانکشن Exit را تا ابد نگه می‌دارد | `BOUND_IDLE_TIMEOUT=180s` روی هر read (مُدِ idle سالم mux هر ۱۵s پینگ می‌شود، پس هرگز نمی‌خورد) |
| ۸ | FIFO پنل/metrics هم استاندارد شد | همان helper |

## ۳. پورت داینامیک SOCKS (مثل یک سرویس)

```bash
# حالت‌ها:
--socks 127.0.0.1:1080     # مثل قبل
--socks auto               # OS یک پورت آزاد انتخاب می‌کند
--socks 127.0.0.1:0        # معادل auto
--socks 127.0.0.1:1080     # اگر 1080 اشغال بود → 1081..1144 اسکن می‌شود
```

- آدرس واقعی بایندشده در لاگ چاپ می‌شود: `[entry] SOCKS5 ... on 127.0.0.1:1081`
- از control plane: متد `pool.socks_addr`، از پنل: فیلد `socks_addr`، از متغیر: `entry::socks_actual()`

## ۴. پنل بهینه‌سازی و مانیتورینگ

```bash
khaymali entry ... --panel 127.0.0.1:9090
khaymali exit  ... --panel 127.0.0.1:9091
khaymali bridge ... --panel 127.0.0.1:9092
# یا متغیر محیطی: KHAYMALI_PANEL=127.0.0.1:9090
```

- `GET /` — داشبورد RTL فارسی (CPU، حافظه RSS، FD، thread، load، ترافیک زنده ↑↓، شمارنده‌های سلامت تانل) با refresh خودکار ۲ ثانیه، دکمه توقف و دانلود JSON
- `GET /api/resources` — JSON خام
- `GET /api/status` — همان خروجی control socket
- `GET /healthz`
- صفر وابستگی جدید؛ فقط `/proc` را می‌خواند؛ کاملاً read-only
- روی همه نقش‌ها (entry/exit/bridge) فعال است

**متد جدید control plane:** `resources.status` — همان JSON پنل، بدون پنل HTTP (برای اسکریپت‌ها/Telegram bot).

**شمارنده‌های جدید Prometheus:**
- `bound_mac_failures_total` — تزریق/خرابی فریم در کانال بایندینگ
- `bound_idle_timeouts_total` — قطع استریم‌های گیرکرده (اثر قطعی‌ها)

## ۵. سرعت

- بافر TCP send/recv روی همه لینک‌های تانل به ۱ MiB بالا رفت (`link::tune`) → سقف BDP مسیرهای پرتأخیر/پرسرعت بالاتر می‌رود؛ حافظه را هسته به‌صورت تنبل تخصیص می‌دهد
- با فیکس dial storm و backoff، وصل‌شدن دوباره بعد از قطعی سریع‌تر است (صف dial بلاک نمی‌شود)
- فیکس backoff base جلوگیری از رشد غیرقطعی فاصله probe ها → بازیابی مسیر سریع‌تر

## ۶. سازگاری

- ادغام کامل با v0.23.0 (fragmentation، netwatch، DNS cache، graceful shutdown، porthop)
- تست `neg_10_control_api_readonly_and_drain` همچنان سبز است (deny پیش‌فرض peers.add/... حفظ شد، با احترام به `KHAYMALI_CONTROL_MUTATE=1`)
- upstream خودش حلقه accept اصلی Exit و metric/control را با `accept_error_pause` فیکس کرده بود؛ بقیه حلقه‌ها توسط این شاخه فیکس و یکسان‌سازی شدند

## ۷. بیلد روی VPS

```bash
git pull && cargo build --release
# اگر باز خطای E0308 دیدید یعنی کد قدیمی است؛ فیکس تک‌خطی:
#   deny_mutate(method)  →  deny_mutate(&method)
```
