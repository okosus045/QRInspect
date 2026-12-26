# QRInspect

**Preview 0.1.0** — [Download the complete source tree (ZIP)](QRInspect-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


[Русский](README.ru.md)

**Inspect what a QR code contains before you decide whether to use it.** QRInspect decodes user-selected images locally and presents URL structure and privacy-sensitive payload types. It never opens links, performs DNS or reputation lookups, starts payments or connects to Wi-Fi.

## Run the native desktop app

Python 3.10+ and Tk are needed for the GUI (Tk is included with typical Windows Python installations; Linux may require its distribution's Tk package). The optional OpenCV decoder is local:

```sh
python -m pip install -r requirements-decode.txt
python gui.py
```

Choose a PNG/JPG/BMP/WebP/TIFF file. The result list shows distinct decoded payloads; select one for its structure, warnings and redacted content. The decoder runs in a separate timeout-bounded process and can be cancelled. Image bytes stay local. Manual text inspection works without OpenCV and does not read the clipboard automatically. No browser is opened.

## CLI

```sh
python qrinspect.py --image tests/fixtures/public-url.png
python qrinspect.py --image tests/fixtures/synthetic-wifi.png --json
python qrinspect.py --text 'https://example.test/'
```

For private existing text, use `--stdin` to avoid exposing it as a command-line argument (be aware that your terminal or the program feeding stdin may still retain input). Output is redacted by default. `--reveal` explicitly displays content with control characters escaped; this may expose secrets to your terminal or redirected file. Do not share such output.

Exit codes: `0` at least one payload inspected, `1` no nonempty text QR decoded, `2` input/decoder error, `130` keyboard cancellation.

## What the warnings mean

- HTTP transport, IP literal or numeric-looking host, non-default port, protocol-relative links, unusual/control characters, internationalized host (punycode/Unicode), and embedded URL user information are flagged. The parsed host is shown separately from redacted userinfo.
- Query, fragment and non-root URL path values are hidden by default. Only simple root web URLs appear unmasked automatically, **not because they have been certified trustworthy**.
- Wi-Fi, authenticator/login, contact, payment and custom-app URI data are hidden. Arbitrary text is also hidden until explicitly revealed; patterns cannot identify every possible secret. Dedicated copy action is disabled for recognized sensitive types. Plain text or a simple web URL can be copied only with a deliberate confirmation; clipboard history may retain it. Reveal may still permit manual selection by the user.
- No site reputation, malware scanning, identity validation, DNS resolution, certificate verification, redirect following or network interaction occurs. The warning list is a structural checklist, not a phishing verdict. Browsers and Python URL/IDNA parsers can disagree on malformed URLs and internationalized host normalization.
- Images are limited to 24 MiB and 16,777,216 pixels. The worker retries a small selection of scales, returns up to 16 distinct decoded text values, and has a 15-second timeout by default. It cannot guarantee all codes are detected; damaged, tiny, unusual or non-UTF-8 codes may fail. OpenCV is third-party local decoding code, not a security sandbox. Raw values are retained in application memory for the session; clearing results is not secure memory erasure. No telemetry or automatic files are written.

## Tests

```sh
python -m unittest discover -s tests -v
```

32 tests. On Linux/Python 3.12 with OpenCV 4.14.0.94: **31 passed**, one native window smoke test skipped (cloud has no display). Actual image decoding tests use four synthetic PNG fixtures: public demo `.test` URL, fake Wi-Fi configuration, two codes, and blank image. Without OpenCV, 25 tests passed and the six image tests plus GUI smoke test were skipped. Synthetic assets can be regenerated with `python tests/generate_fixtures.py` (optional ReportLab and Pillow only for regeneration). There are no real credentials in the fixtures. Windows/macOS GUI and rendering have not been verified here; CI matrix included.

MIT license for original QRInspect code and fixtures. OpenCV and other independently installed dependencies retain their respective licenses.

Recognizable credential-like hostname markers are hidden as well; unusual hostname syntax prevents automatic full-payload display. Other hostname identity/secret formats may still be visible.
