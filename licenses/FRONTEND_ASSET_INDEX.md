# Frontend asset provenance index

**Verification:** GitHub Actions run #835, 2026-12-29. All five external resources, including the separate WOFF2 font preload, passed the verifier's SRI and host/redirect checks.  
**Verifier:** `scripts/verify_frontend_sri.mjs`.  
**Result:** five external assets fetched successfully; final URLs remained on approved HTTPS hosts; all five downloaded byte streams matched the exact SRI values in `app/templates/dashboard.html`.

The SHA-256 values below identify the exact CDN response bytes observed by CI. The verifier also enforces a 2 MiB per-asset maximum and a 15-second fetch timeout. This is a reproducible observation of the pinned CDN content at verification time, not a guarantee that a CDN will serve the same bytes forever; SRI continues to enforce the browser-side digest.

| Asset | Version/tag | Exact URL | Size (bytes) | SHA-256 | SRI |
|---|---|---|---:|---|---|
| Bootstrap CSS | 5.3.9 | `https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/css/bootstrap.min.css` | 232360 | `9caac977a0af0c2229abd397eee3345899c4020da2a1a0b711c1cc543fe3719d` | `sha384-yEPZ7jP9S0QKiUQ0m3jjsO4ProIW7wvR9gXkI7JOGa2XVsw53Yke2bsdkBbjmmiX` |
| Bootstrap Icons CSS | 1.13.2 | `https://cdn.jsdelivr.net/npm/bootstrap-icons@1.13.2/font/bootstrap-icons.min.css` | 87008 | `79c99c1a1e0e937f808a58165728b7ed00800f02ef5efcfcd10dfe71464e675d` | `sha384-nWN3KqaaVcbEsCjLSV+2jMjh62Iny/+mN3srM8TZeM8N6aj7eDl5wwYggjAJ4/sJ` |
| Bootstrap Icons WOFF2 font | 1.13.2 | `https://cdn.jsdelivr.net/npm/bootstrap-icons@1.13.2/font/fonts/bootstrap-icons.woff2?e34853135f9e39acf64315236852cd5a` | 134012 | `2b7689746f87e0beeae25338bc021dd2515c2f6f003f3d3d064d878d380b2150` | `sha384-3244+MXg/RYJtpyex6rHizzzKnMvpfOn/NclFlkM8AIgKtYHT8CLQEJx6xyDFEpr` |
| Chart.js UMD bundle | 4.6.1 | `https://cdn.jsdelivr.net/npm/chart.js@4.6.1/dist/chart.umd.min.js` | 210082 | `87364cc2b2a76a6684929e7d6b80b18a897794db38400caff1fcf1791c6925d2` | `sha384-Emf5ZVIUiarAdhkgtqK+5/Z5qIvM6QoVrS+qAVtfyZVuD5lIHrac0me485+Antp0` |
| Socket.IO browser client | 4.8.4 | `https://cdn.socket.io/4.8.4/socket.io.min.js` | 47295 | `d5d79a35039e860b32bdef4795528b05c2f788d4b2d9dacc913120e2878f7b3f` | `sha384-fBrXvbDtHoeKWJ/hcA6M+YGueiDW+h45I7V6F2kD1S8bOkrF9rZYPLVkCR6BLR/1` |

## License source comparison

The retained MIT license texts were compared with the exact upstream source tags and matched after line-ending normalization:

- Bootstrap: `twbs/bootstrap@v5.3.9/LICENSE`
- Bootstrap Icons: `twbs/icons@v1.13.2/LICENSE`
- Chart.js: `chartjs/Chart.js@v4.6.1/LICENSE.md`
- Socket.IO client: `socketio/socket.io@socket.io-client@4.8.4/LICENSE`

The Bootstrap Icons font is explicitly preloaded with its own SRI digest, because SRI on the stylesheet does not automatically cover font files referenced by CSS. The repository continues to load these assets from version-pinned CDNs; they have not been self-hosted or bundled into the source snapshot.
