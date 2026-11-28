# tests/fixtures/ — recorded live responses (contract S2)

Each file is the **real payload** captured once from the live endpoint
during the S2 build (not an invented shape). The offline test suite serves
these verbatim from a local `http.server`; no test touches the internet.

| file | captured from |
|---|---|
| `nvd.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0` (7-day last-modified window, one page of 50 real CVEs) |
| `osv_pypi_requests.json` / `osv_pypi_flask.json` / `osv_pypi_django.json` | `POST https://api.osv.dev/v1/query` per package |
| `osv_npm_express.json` / `osv_npm_lodash.json` | same |
| `osv_maven_log4j_core.json` | same (contains GHSA-jfh8-c2jp-5v3q with alias CVE-2021-44228 → the KEV-provable row) |
| `github_advisories.json` | `GET https://api.github.com/advisories?per_page=100&type=reviewed` (page 1, 100 advisories, incl. one null `cve_id`) |
| `cisa_kev.json` | CISA KEV feed, official CISA mirror `github.com/cisagov/kev-data` (catalogVersion 2026.11.25, 1805 entries, CC0). The canonical `cisa.gov` URL 403-blocks datacenter IPs at the CDN edge; the mirror carries byte-identical CISA data |
| `nuclei_cves.json` | `GET https://api.github.com/repos/projectdiscovery/nuclei-templates/contents/http/cves` (real listing of year directories) |
