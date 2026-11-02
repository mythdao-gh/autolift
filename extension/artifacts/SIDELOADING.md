# Sideloading autolift 0.1.0

## Chromium (developer mode)
1. Open chrome://extensions
2. Enable "Developer mode" (top right)
3. "Load unpacked" → select the `chromium/` directory next to this file

## Firefox (temporary)
1. Open about:debugging#/runtime/this-firefox
2. "Load Temporary Add-on…" → select `firefox/manifest.json`
Note: temporary add-ons are removed on browser restart. Permanent
installation requires an AMO-signed build: upload
`autolift-0.1.0-firefox.zip` at
https://addons.mozilla.org/developers/ (choose "self-hosted"/unlisted for
a signed .xpi without store listing).

## Store publishing
- Chrome Web Store: upload `autolift-0.1.0-chromium.zip`
  at https://chrome.google.com/webstore/devconsole
- Firefox AMO: upload `autolift-0.1.0-firefox.zip` at
  https://addons.mozilla.org/developers/addon/submit/
