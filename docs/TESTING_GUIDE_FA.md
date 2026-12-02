# راهنمای تست نسخه 0.22.15 (قدم به قدم)

این نسخه بدون کامپایلر نوشته شده. تا مرحله ۳ موفق نشود، به بقیه نرسید.
نیازمندی‌ها: Ubuntu 22.04/24.04، Rust 1.85 (با `rustup`؛ فایل `rust-toolchain.toml` خودش نسخه را قفل می‌کند)،
python3، iproute2 (برای netem، با root).

## مرحله ۱ — آماده‌سازی دو نسخه

```
mkdir -p ~/kh && cd ~/kh
unzip khaymali-v0_22_14-full.zip -d old     # نسخه قبلی (همان فایلی که اول فرستادید)
unzip khaymali-v0_22_15-full.zip -d new
(cd old/khaymali_full/khaymali-main && cargo build --locked --release)
(cd new/khaymali-main              && cargo build --locked --release)
```
اگر نسخه‌ی ۰.۲۲.۱۴ روی `--locked` خطای Cargo.lock داد، طبیعی است (همان ناهماهنگی که در ۰.۲۲.۱۵ درست شد).
برای آن نسخه بدون `--locked` بسازید.

اگر `cargo build` در نسخه‌ی جدید خطای کامپایل داد، **متن کامل خطا را برایم بفرستید**؛ این محتمل‌ترین مشکل است
چون کد کامپایل نشده بود.

## مرحله ۲ — تست‌های واحد و امنیتی (نسخه جدید)

```
cd ~/kh/new/khaymali-main
cargo test --locked --lib
cargo test --locked --test neg_security
```
باید همه پاس شوند. تست‌های جدید: `pacer_tests::*` و در intelligence
`idle_zero_goodput_sample_does_not_trigger_fast_attack` و `stale_paths_are_reported_as_not_fresh`.
هر تست شکست‌خورده را با خروجی کامل بفرستید.

## مرحله ۳ — مجموعه‌ی تأیید خود پروژه

```
bash scripts/verify_build_and_tests.sh
sudo NETEM=1 bash scripts/verify_build_and_tests.sh     # پروفایل‌های tc netem (loss، latency، reorder)
```

## مرحله ۴ — مقایسه A/B (مهم‌ترین مرحله)

```
bash scripts/compare_builds.sh \
  ~/kh/old/khaymali_full/khaymali-main/target/release/khaymali \
  ~/kh/new/khaymali-main/target/release/khaymali \
  /tmp/cmp-shadow
```
ترتیب اجرا ABBA است و همزمان A/A (نسخه با خودش) برای اندازه‌گیری نویز اجرا می‌شود.
زمان: ساعت‌ها ممکن است طول بکشد؛ روی سرور آزاد اجرا کنید و همزمان کار سنگین دیگری نکنید.

**نحوه‌ی خواندن:** اول بلوک‌های A/A را ببینید. فقط تفاوتی که از تفاوت A/A بزرگ‌تر باشد واقعی است.
- نسخه جدید روی `clean` نباید بدتر باشد (گیت اسکریپت، exit code 1 یعنی بدتر).
- روی `harsh`/`throttle` انتظار می‌رود بهتر یا برابر باشد. اگر بدتر بود، تغییر مربوط را برگردانید (پایین).

## مرحله ۵ — مقایسه‌ی LTO

```
bash scripts/build_lto_profiles.sh /tmp/lto
```
بعد هر سه باینری را با `compare_builds.sh` مقایسه کنید، مثلاً:
```
bash scripts/compare_builds.sh /tmp/lto/khaymali-release-thin /tmp/lto/khaymali-release /tmp/cmp-lto
```
اگر fat به‌ازای زمان بیلد و حجم سود محسوسی نداشت، در `Cargo.toml` به `thin` برگردید.

## مرحله ۶ — آزمایش حالت active هوش (فقط بعد از مرحله ۴)

```
KHAYMALI_NLP_MODE=active bash scripts/compare_builds.sh OLD NEW /tmp/cmp-active
```
فقط اگر روی `clean` بدتر نشد و روی `harsh` بهتر شد، `active` را روی سرور آزمایشی روشن کنید.
یادگیری آنلاین (`KHAYMALI_NLP_ONLINE_LEARNING`) را روشن نکنید مگر با داده‌ی معتبر و تست تکرارپذیر.

## مرحله ۶.۵ — تست روی شبکه‌ی واقعی

شبیه‌سازی جای شبکه‌ی واقعی را نمی‌گیرد. یک Entry/Exit روی مسیر واقعی (یا VPS در همان منطقه‌ی هدف)
بگذارید و چند روز لاگ و `khaymali status`/متریک‌ها را نگاه کنید. به‌خصوص: نرخ reset اتصال، زمان بازیابی بعد از قطعی،
و اینکه فشار سانسور (`censor_pressure`) منطقی بالا و پایین می‌شود یا مدام نوسان دارد.

## مرحله ۷ — بازگشت (rollback)

- Pacer را برگردانید: در `link.rs`/`mux.rs`/`forward.rs` هر `pacer.pace(...)` را به همان کد قبلی (`sleep`) برگردانید،
  یا ساده‌تر: `patch -R -p3 < ../khaymali-v0_22_15.patch` روی پوشه‌ی جدید (نسخه‌ی ۰.۲۲.۱۴ را می‌دهد).
- هر تغییر جدا هم در پچ جداست؛ می‌توانید فقط یک فایل را برگردانید.

## چه چیزی را برایم بفرستید

1. خروجی `cargo build` / `cargo test` اگر خطا داشت.
2. `summary.txt` و فایل‌های JSON از `/tmp/cmp-shadow` (و `cmp-active` اگر اجرا شد).
3. `lto_report.csv`.
4. اگر `perf` دارید: `perf record -g` روی Entry زیر بار و flamegraph (برای مرحله‌ی کاهش کپی‌ها در `mux.rs`).

## مرحله‌ی بعدی توسعه (بعد از تأیید)

طراحی Credit Flow Control در `docs/FLOW_CONTROL_DESIGN.md` آماده است. پیاده‌سازی آن بعد از سبز شدن
مراحل ۱ تا ۴ انجام می‌شود، چون روی آن مبنا باید اندازه‌گیری شود.
