# مقایسهٔ Khaymali با تانل‌های شناخته‌شده (۲۰۲۶-۱۱-۳۰)

منبع: README و ویکی‌های عمومی Hysteria2، sing-box/Xray، rathole و پروژه‌های پیرامونی (Nova-Server، clash-rs، Splicore). کد آن‌ها کپی نشده؛ فقط ایده‌ها بررسی شد.

| قابلیت | منبع | وضعیت در Khaymali |
|---|---|---|
| Port hopping روی UDP (فاصلهٔ ثابت یا تصادفی) | Hysteria2 | منطق خالص اضافه شد: `src/porthop.rs` (تست دارد). **به udp_transport وصل نیست.** |
| Obfuscation بستهٔ UDP (Salamander) | Hysteria2 | ندارد. پیشنهاد: لایهٔ XOR/BLAKE2 روی datagram. |
| Brutal / نرخ ثابت congestion | Hysteria2, sing-box | ندارد. طراحی FEC/ARQ جداست؛ نیاز به benchmark. |
| Pin کردن هویت سرور | Hysteria2 (pinSHA256) | مشابهش هست: کلید استاتیک Noise (`--exit-pub`). |
| Masquerade / decoy | Hysteria2, REALITY | هست: camo + fallback. |
| Heartbeat لایهٔ برنامه + retry interval | rathole | retry با backoff و jitter هست (`recovery.rs`, `adapt.rs`). heartbeat جدا برای لینک تکی ندارد. |
| Noise handshake | rathole | هست. |
| Hot reload پیکربندی | rathole | ندارد. |
| ترنسپورت‌های متعدد (ws, wss, udp, ssh) | wstunnel, sing-box | هست. |
| سهمیه/محدودیت سرعت به‌ازای سرویس | Nova, frp | هست: `quota=`, `rate=` در forward. |

## ادعاهایی که نمی‌شود کرد
- هیچ بهبود سرعت یا پایداری اندازه‌گیری نشده. اینجا کامپایلر و شبکه نیست.
- هوش (`intelligence.rs`, `kani_nlp.rs`) و autopilot در این مرحله تغییر نکردند: بدون benchmark (`tests/stress_harsh.sh` + `scripts/compare_builds.sh`) تغییر heuristic فقط حدس است.

## گام‌های بعدی با اولویت
1. اجرای تست‌ها روی سرور (دستورها در CHANGELOG).
2. وصل کردن `porthop` به carrier UDP + `nft` redirect روی Exit، پشت یک flag پیش‌فرض خاموش.
3. Flow control مبتنی بر credit در mux (رفع علت محتمل `throttle_256k`).
4. A/B با `compare_builds.sh` برای هر تغییر.
