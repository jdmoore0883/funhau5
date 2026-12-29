# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Paging for any list: page numbers, page sizes and the pager's links.

A view counts its rows, asks for a Page from the query string, fetches
LIMIT page.size OFFSET page.offset, and hands the Page to the pager macro
(templates/parts/pager.html) with the endpoint and the arguments to keep
(filters). Anything odd in the query string falls back to the first page
and the default size; a page past the end shows the last one.
"""

from dataclasses import dataclass

SIZES = (25, 50, 100, 200)
DEFAULT_SIZE = 50
# Page links on each side of the current page.
RADIUS = 2


@dataclass(frozen=True)
class Page:
    number: int
    size: int
    total: int
    sizes: tuple = SIZES

    @property
    def pages(self):
        return max(1, -(-self.total // self.size))

    @property
    def offset(self):
        return (self.number - 1) * self.size

    @property
    def first_row(self):
        return 0 if self.total == 0 else self.offset + 1

    @property
    def last_row(self):
        return min(self.total, self.offset + self.size)

    @property
    def has_previous(self):
        return self.number > 1

    @property
    def has_next(self):
        return self.number < self.pages

    def window(self, radius=RADIUS):
        """Page numbers to link, None where some are left out:
        1 … 4 5 [6] 7 8 … 20."""
        low = max(1, self.number - radius)
        high = min(self.pages, self.number + radius)
        out = []
        if low > 1:
            out.append(1)
            if low > 2:
                out.append(None)
        out.extend(range(low, high + 1))
        if high < self.pages:
            if high < self.pages - 1:
                out.append(None)
            out.append(self.pages)
        return out


def _int(text, limit=9):
    text = (text or "").strip()
    return int(text) if text.isdigit() and len(text) <= limit else None


def from_args(args, total, sizes=SIZES, default_size=DEFAULT_SIZE):
    """The Page asked for in the query string (page, size)."""
    size = _int(args.get("size"))
    if size not in sizes:
        size = default_size
    total = max(0, int(total))
    pages = max(1, -(-total // size))
    number = _int(args.get("page")) or 1
    return Page(number=min(max(1, number), pages), size=size, total=total, sizes=tuple(sizes))
