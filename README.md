# Cached App Resource

A Joget DX 9 web-service plugin that serves an app's **App Resources** with cache validators and safer headers. It stands in until Joget's own `/web/app/{appId}/resources/{file}` does this. That route sends no `ETag` or `Last-Modified`, never answers 304, and serves HTML inline on the Joget origin without a sandbox.

## URL

```
/jw/web/json/app/{appId}/{version}/plugin/org.joget.cachedresource.CachedAppResource/service?file={name}[&h={hash}]
```

Sibling files must be linked as `service?file=other.js` (relative). A plain `other.js` link does not resolve under this URL.

## What it sends

| | |
|---|---|
| Permission | The resource's own Permission plugin, exactly as Joget runs it. Refused or missing files get 404. |
| `ETag` | Weak (`W/`) SHA-256 of the content, cached per file and modified time. It is weak because Tomcat does not gzip a response with a strong ETag. |
| `Last-Modified` | The file's modified time. `If-None-Match` and `If-Modified-Since` are answered with 304. |
| `Cache-Control` | `private, no-cache` (signed-in only) or `public, no-cache` (public resource). When `h` is a prefix (8+ hex) of the content's SHA-256: `max-age=31536000, immutable`. |
| `Content-Security-Policy` | Always `frame-ancestors 'self'`. HTML, SVG and XML files also get `sandbox allow-scripts allow-forms allow-popups allow-downloads` (opaque origin) unless they are listed in the app environment variable **`cachedResourceSameOrigin`** (comma-separated file names). |
| Other | `X-Content-Type-Options: nosniff`, `Content-Disposition: inline`. Cross-site requests (another `Origin`, or `Sec-Fetch-Site: cross-site`) get 403. Only GET and HEAD are accepted. |

## File names

A file is served only if all of these hold:

1. The name has no `/`, `\\`, `%` or control character, does not start with `.` and has no `..`.
2. The app version has a resource row with that exact name (Joget's upload stores cleaned names only).
3. Joget's own `SecurityUtil.normalizedFileName` accepts it.
4. The resolved file sits directly in `app_resources/{appId}/{version}/`.

Anything else gets the same plain 404 as a missing file. Tested payloads include `../`, `..%2F`, double-encoded `%252e%252e%252f`, `..%5C`, absolute paths and `%00`.

## Limits

- **No Referer:** `/web/json/*` goes through Joget's JsonResponseFilter, which answers 400 when the Referer is not the server's own domain, unless the JSONP whitelist is `*`. Iframes, scripts and styles always send a Referer. Typing the URL straight into a new tab does not, so that gets 400.
- **No range requests:** there is no `Range` support (`Accept-Ranges` is not sent), so it is not for video.
- **A sandboxed page cannot load its own files through the plugin.** A sandboxed page has an opaque origin, so the browser sends each of its requests to the plugin with `Sec-Fetch-Site: cross-site`. The cross-site check then answers 403. This covers scripts, styles, images and `fetch`, including sibling files of the same app. Measured on 2026-12-20, with Stroke Studio's `studio.html` sandboxed: `service?file=chars.js` from inside it returned 403, and the page reported "Embedded stroke data failed to load". Workarounds:
  - list the page in `cachedResourceSameOrigin`, only for a page you trust;
  - or inline what it needs.

  The same opaque origin also means the page's own requests carry no session. Any resource or JSON API that needs a signed-in user answers as if no one were signed in.
- **Service worker:** Joget's `basesw.js` still sits in front. Its `fetch()` uses the HTTP cache, so the 304s and the immutable caching carry through it.

## Build and install

```bash
mvn -o clean package
```

Upload `target/cached-app-resource-1.0.0.jar` in Settings > Manage Plugins.

`-o` builds offline from your local Maven repository; drop it on the first build so Maven can fetch `wflow-core` from the Joget repository.

## License

Apache License 2.0. See [LICENSE](LICENSE).
