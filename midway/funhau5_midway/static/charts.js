// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 jdmoore0883
//
// The device pages' charts: each .chart element names its data
// (data-src, JSON from the Midway: {"labels": [...], "rows": [[seconds,
// ...]]} or {"error": "..."}; "flags": one blocklist colour per series, drawn
// as stacked bars; "marks": [{"at": seconds, "label": "..."}], each drawn as
// a dashed line, e.g. a honeypot's resets), drawn with Debian's dygraphs. Colours come
// from the theme's CSS variables. The legend is plain text (no inline
// styles: the Content Security Policy blocks them).

(function () {
  "use strict";

  function themeColour(name, fallback) {
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || fallback;
  }

  function message(el, text) {
    el.textContent = "";
    const p = document.createElement("p");
    p.className = "muted chart-message";
    p.textContent = text;
    el.appendChild(p);
  }

  function legend(data) {
    if (data.x == null) {
      return "";
    }
    const parts = [new Date(data.x).toISOString().slice(0, 16).replace("T", " ")];
    for (const s of data.series) {
      if (s.isVisible && s.yHTML !== undefined) {
        parts.push(s.labelHTML + ": " + s.yHTML);
      }
    }
    return parts.join(" · ");
  }

  // A blocklist's colour (app.css, .flag-<name>).
  function flagColour(name) {
    const probe = document.createElement("span");
    probe.className = "flag-" + name;
    document.body.appendChild(probe);
    const value = getComputedStyle(probe).getPropertyValue("--flag").trim();
    probe.remove();
    return value || themeColour("--error", "#ff6b6f");
  }

  // Stacked bars. Each series comes with its place in the stack, the first on
  // top, and is drawn down to the axis; the next ones cover what is theirs.
  function bars(e) {
    const points = e.points;
    const ctx = e.drawingContext;
    const base = e.dygraph.toDomYCoord(0);
    const step = points.length > 1 ? points[1].canvasx - points[0].canvasx : 8;
    const width = Math.max(Math.min(step - 1, 24), 1.5);
    const gap = themeColour("--panel", "#1e1828");
    for (const p of points) {
      const height = base - p.canvasy;
      if (!p.yval || !(height > 0)) {
        continue;
      }
      ctx.fillStyle = gap;
      ctx.fillRect(p.canvasx - width / 2, p.canvasy - 1, width, height + 1);
      ctx.fillStyle = e.color;
      ctx.fillRect(p.canvasx - width / 2, p.canvasy, width, height);
    }
  }

  // A dashed line and its label at each mark, under the series.
  function markUnderlay(marks) {
    return (ctx, area, g) => {
      const colour = themeColour("--muted", "#a79db3");
      ctx.save();
      ctx.strokeStyle = colour;
      ctx.fillStyle = colour;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 3]);
      ctx.font = "11px sans-serif";
      ctx.textBaseline = "top";
      for (const m of marks) {
        const x = Math.round(g.toDomXCoord(m.at * 1000)) + 0.5;
        if (x < area.x || x > area.x + area.w) {
          continue;
        }
        ctx.beginPath();
        ctx.moveTo(x, area.y);
        ctx.lineTo(x, area.y + area.h);
        ctx.stroke();
        ctx.fillText(String(m.label || ""), x + 3, area.y + 2);
      }
      ctx.restore();
    };
  }

  function flagOptions(flags) {
    return {
      colors: flags.map(flagColour),
      stackedGraph: true,
      plotter: bars,
      highlightCircleSize: 0,
      xRangePad: 8,
      axes: {
        y: {
          // Whole lookups only.
          axisLabelFormatter: (y) => (Number.isInteger(y) ? y.toLocaleString("en-CA") : ""),
        },
      },
    };
  }

  function draw(el) {
    fetch(el.dataset.src, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then((answer) => {
        if (!answer.ok) {
          throw new Error("The Midway answered " + answer.status + ".");
        }
        return answer.json();
      })
      .then((data) => {
        if (data.error) {
          message(el, data.error);
          return;
        }
        if (!Array.isArray(data.rows) || data.rows.length === 0) {
          message(el, "No data in this range.");
          return;
        }
        const rows = data.rows.map((r) => [new Date(r[0] * 1000), ...r.slice(1)]);
        const legendEl = el.parentElement.querySelector(".chart-legend");
        el.textContent = "";
        new Dygraph(el, rows, {
          labels: data.labels,
          labelsUTC: true,
          labelsKMB: true,
          legend: "always",
          labelsDiv: legendEl,
          legendFormatter: legend,
          colors: [
            themeColour("--accent", "#f2b84b"),
            themeColour("--ok", "#6fddbe"),
            themeColour("--error", "#ff6b6f"),
          ],
          axisLineColor: themeColour("--line", "#3a2f48"),
          gridLineColor: themeColour("--line-soft", "#2a2236"),
          axisLabelFontSize: 12,
          includeZero: true,
          strokeWidth: 1.5,
          connectSeparatedPoints: false,
          ...(data.flags ? flagOptions(data.flags) : {}),
          ...(Array.isArray(data.marks) && data.marks.length
            ? { underlayCallback: markUnderlay(data.marks) }
            : {}),
        });
      })
      .catch((err) => message(el, "The chart couldn't be loaded: " + err.message));
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (typeof Dygraph === "undefined") {
      for (const el of document.querySelectorAll(".chart")) {
        message(el, "Charts need Debian's libjs-dygraphs (on the main server, run sudo funhau5-setup base).");
      }
      return;
    }
    for (const el of document.querySelectorAll(".chart[data-src]")) {
      draw(el);
    }
  });
})();
