# HeaderGuard

HeaderGuard is a passive, local-first audit for HTTP response security headers. It reads a pasted response or saved `curl -I` output and explains the browser protections that are present, weak, or missing. It makes no network requests and does not probe a target.

## Browser dashboard and GitHub Pages

Open `index.html` locally or publish this directory as its own GitHub Pages repository. The included `.github/workflows/pages.yml` deploys the static dashboard from the `main` branch when Pages is configured to use GitHub Actions.

1. Paste an authorized HTTP response or load the synthetic sample.
2. Add an optional target label.
3. Select **Run passive audit**.
4. Review each control and export the JSON report.

## Docker CLI

```sh
docker build -t headerguard .
mkdir -p reports
docker run --rm \
  -v "$PWD/samples:/data:ro" \
  -v "$PWD/reports:/reports" \
  headerguard /data/response.txt --target synthetic.example.test --output /reports/report.json
```

The sample is synthetic. Review only responses you are authorized to inspect. This tool is a posture aid, not a penetration test, compliance certification, or substitute for testing your deployment in context.

## Controls

The baseline covers HSTS, Content-Security-Policy, MIME sniffing, frame protection, referrer policy, Permissions-Policy, session cookie attributes, and server disclosure. The score is a transparent heuristic: pass = 100% of a control, warning = 50%, failure = 0%.

## License

MIT. See [LICENSE](LICENSE).

---

## Architecture & Repository Map

```mermaid
flowchart TD
    root["headerguard"]
    root --> n0[".github/ (1 files): GitHub Actions workflows"]
    root --> n1["reports/ (1 files): Evaluation"]
    root --> n2["samples/ (1 files): Project file"]
    root --> n3[".dockerignore: Project file"]
    root --> n4[".nojekyll: Project file"]
    root --> n5["app.js: JavaScript module"]
    root --> ci[".github Workflows (CI)"]
```

## Project Overview

| Attribute | Details |
| --- | --- |
| **Repository** | `headerguard` |
| **Status** | Active repository |
| **Files (tracked scope)** | 13 |
| **Primary Languages** | HTML (1), CSS (1), Python (1), JavaScript (1) |
| **Tests** | None detected |
| **CI / Workflows** | GitHub Actions |
| **License** | Present (`LICENSE`) |

## Repository Structure

| Path | Type | Files | Purpose |
| --- | --- | ---: | --- |
| `.github/` | Directory | 1 | GitHub Actions workflows and templates |
| `reports/` | Directory | 1 | Evaluation and audit reports |
| `samples/` | Directory | 1 | Project directory |
| `.dockerignore` | File | 1 | Project file |
| `.gitignore` | File | 1 | Git ignore rules |
| `.nojekyll` | File | 1 | Project file |
| `app.js` | File | 1 | JavaScript module |
| `Dockerfile` | File | 1 | Container image definition |
| `headerguard.py` | File | 1 | Python source module |
| `index.html` | File | 1 | Web application entry page |
| `LICENSE` | File | 1 | License terms |
| `README.md` | File | 1 | Project documentation |
| `styles.css` | File | 1 | Stylesheet |

## Quick Reference Commands

| Task | Command |
| --- | --- |
| **Local preview** | `python3 -m http.server 8000` |
