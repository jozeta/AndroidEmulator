# Map: group by (short design)

Owner request, 2026-12-18: "is it possible to add different types of grouping, a flat view, just
grouping by sites/url, and a view that groups sites under the app that did the connections? add
other ways to group them as well". The owner chose Flat list, Site, App › Site and Site › App
(Domain, Status and Device groupings were offered and not chosen).

## What changes

The Traffic tab's Map view gets a **Group by** menu with four choices:

| Choice | Tree |
|---|---|
| App › Site (default, today's view) | App › Host › Path template › Method |
| Site › App | Host › App › Path template › Method |
| Site | Host › Path template › Method (all apps merged) |
| Flat list | One row per endpoint (host + path template + method), no tree; sortable columns |

- Every grouping keeps today's leaf facts: request count, status classes, errors, findings, and
  "Show flows" (`package:=` and host/path filters as today). The Flat list has sortable
  columns: Site, Path, Method, Requests, Statuses, Errors, Findings, Apps (the apps that used
  the endpoint, "unknown" when none could be named).
- The choice is saved per device window in `ui_state` (a plain enum value), like the other view
  settings; the default is App › Site.
- Caps stay as today (`MAX_HOSTS`, `MAX_TEMPLATES`); the map is still built in one pass over the
  rows; names stay plain and cut; the Markdown export and "Copy list" follow the chosen
  grouping. Expand/collapse state is kept per grouping.
- Nothing hover-only; the menu is a plain dropdown (no text field).

## Approaches

1. **One builder, grouping as a parameter** (chosen): `build_map_where` gains a `MapGrouping`
   and builds the chosen tree in the same pass; the flat list is the leaves without parents.
   One place for caps, sanitising and counts.
2. Build App › Site always and regroup in the UI: cheaper to write, but the UI would redo
   counting and caps every frame, and the export would differ from the view.
3. Separate builders per grouping: duplicates the caps and the sanitising.

## Left to the builder

The exact enum and field names, the flat list's default sort (Requests, descending), and how
"N more" is shown per grouping.
