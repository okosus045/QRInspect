# QRInspect 0.2.0
Native Rust desktop and CLI local QR text inspection. Select a local image or manually enter an existing payload. Results redacted by default; no URL opening, network lookup, Wi-Fi, payment or app action.
[Русский README](README.ru.md)

    cargo run --release -- --gui
    cargo run --release -- --image tests/fixtures/public-url.png
    cargo run --release -- --image tests/fixtures/synthetic-wifi.png --json
    cargo run --release -- --text 'https://example.test/'
    cargo run --release -- --stdin --json
    cargo test --no-default-features

For private payloads, prefer explicit stdin (the supplying program may retain input). --reveal explicitly shows complete escaped text; do not share revealed terminal output. GUI provides a distinct selection for each result, structural details, reveal confirmation, and explicit copy confirmation only for eligible ordinary text or simple root web URLs; clipboard history can retain content. No automatic clipboard reads or files. Clearing is not secure memory erasure.

Detects common Wi-Fi, authentication, payment, contact/calendar, custom URI and possible-secret payloads without showing their values. Web URL host structure, scheme, port, userinfo presence, path/query/fragment presence, numeric/IP, local/internationalized host, normalization and unusual characters. Most values and credential-like hostname markers hidden. Simple root URL may be displayed by default, not certified trustworthy. Other secret-like values/hostnames can evade heuristics; manually review before sharing. Control/invisible characters escaped. No site reputation, identity, certificate, redirect or malware checks. Rust URL normalization can differ from other software.

Pure local quircs decoder in a separate same-executable subprocess; PNG/JPEG/WebP/BMP/TIFF up to 24 MiB and 16,777,216 pixels, maximum side 32,768; image decoder allocation request limit 160 MiB (not a universal guarantee). Worker stdout max 4 MiB; 1–90 second configurable timeout (default15), cancel, optional Unix address-space/CPU limits. Small bounded rescaling retries, up to 16 distinct valid UTF-8 nonempty values, ≤32,768 characters per value. No guarantee of detecting all/damaged/tiny/non-UTF8 codes. First image frame/page only; decoder isolation is not a security sandbox, Windows memory is not globally capped. Use trusted local files. Exit 0 inspected, 1 no nonempty QR, 2 error.

Linux actual CLI verified blank, public URL, fake Wi-Fi and multi-code synthetic images. Tests and GUI compilation verified; Windows and interactive GUI unverified. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](QRInspect-0.2.0-native-source.zip)
