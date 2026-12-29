# Midway: the Funhau5 web UI

The dashboard on the main server: Flask with Jinja2 pages and htmx, SQLite, a job worker of its own, behind nginx and Gunicorn. On the main server everything comes from Debian 13's packages; Stage 2 installs it.

## Layout

| Path | What |
| --- | --- |
| `funhau5_midway/` | The app: pages, logins and sessions, jobs, themes, the back end (Proxmox and the root runner). |
| `worker/funhau5-worker` | The job worker (service `funhau5-worker`, user `roustabout`). |
| `runner/funhau5-run` | The root runner, the only way the Midway gets anything done as root. |
| `themes/midnight-midway/` | The default theme: `theme.css`, `theme.yml`, `fonts/`. |
| `themes/blacklight/`, `themes/retrowave/`, `themes/shooting-gallery/` | Built-in alternatives, same layout. |

## Themes

One folder per theme, with `theme.css` (colours and fonts as CSS custom properties; see Midnight Midway's for the full list), `theme.yml` (`title`, `author`, `licence`, `version`, `description`) and optionally `fonts/`. The operator's own go in `/etc/funhau5/midway/themes/`. A theme can't load anything from elsewhere: the pages' Content Security Policy allows only the Midway's own files.
