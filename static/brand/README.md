# Lynceus brand assets

Lynceus Real-time Network Diagnostics (short: Lynceus, LRND). All files are original, hand-written SVG. No raster, no embedded fonts.

Four symbol candidates are provided (A, B, C1, C2). Pick one, then drop the other sets. C1 is the recommended one.

## Files

| File | Purpose |
|---|---|
| `lynceus-mark.svg` | Candidate A symbol (folded prism "L" with a line of sight passing through), colour, 64 x 64 |
| `lynceus-mark-mono.svg` | Candidate A, single colour (`currentColor`) |
| `lynceus-wordmark.svg` | Candidate A symbol + "Lynceus" + tagline, for light backgrounds |
| `lynceus-wordmark-dark.svg` | Same, for dark backgrounds |
| `favicon.svg` | Candidate A, heavier line and node for 16 px tabs |
| `lynceus-mark-b.svg` | Candidate B symbol (aviator sunglasses with a network path reflected across both lenses), colour |
| `lynceus-mark-b-mono.svg` | Candidate B, single colour (`currentColor`) |
| `lynceus-wordmark-b.svg` | Candidate B wordmark, light backgrounds |
| `lynceus-wordmark-b-dark.svg` | Candidate B wordmark, dark backgrounds |
| `favicon-b.svg` | Candidate B simplified for 16 px (two nodes, heavier line, no rim) |
| `lynceus-mark-c1.svg` | Candidate C1: gradient product tile (radius 22%), white angular glasses outline with a thin path line and two nodes. Use at 32 px and above |
| `favicon-c1.svg` | Candidate C1 for 16 to 24 px: same tile, solid lenses, no path (edges on the 16 px grid) |
| `lynceus-wordmark-c1.svg` / `lynceus-wordmark-c1-dark.svg` | Candidate C1 wordmark, light / dark backgrounds |
| `lynceus-mark-c2.svg` | Candidate C2: same tile, white tufted lynx ear standing on a sight line that ends in a node |
| `favicon-c2.svg` | Candidate C2 favicon (same drawing as the mark) |
| `lynceus-wordmark-c2.svg` / `lynceus-wordmark-c2-dark.svg` | Candidate C2 wordmark, light / dark backgrounds |
| `login-art.svg` | Login screen illustration on a flat `#1e282e` field, viewBox 1200 x 900, `preserveAspectRatio="xMidYMid meet"`. The scene is centred (x 230 to 970, y 230 to 670) with empty margin all round |

## Colours

| Token | Hex | Use |
|---|---|---|
| Indigo light | `#7C87FF` | Gradient start of the prism stem / lenses |
| Indigo | `#3D55E6` | Gradient end of the stem, lens mid tone |
| Indigo deep | `#2F45CC` | Lens gradient end (candidate B) |
| Cyan strong | `#1FB2E6` | Gradient start of the prism foot, frame |
| Cyan line | `#2CBCEB` | Line of sight and node (candidate A) |
| Cyan soft | `#6FD3F2` | Gradient end, nodes on lenses, line icons in the login art |
| White | `#FFFFFF` | The part of the line that is inside the prism / on the lens |
| Ink | `#141B33` | Wordmark on light backgrounds |
| Ink soft | `#56627F` | Tagline on light backgrounds |
| Snow | `#F4F7FF` | Wordmark on dark backgrounds |
| Mist | `#9FB4DA` | Tagline on dark backgrounds |
| Tile gradient C1 | `#2F6FB5` → `#5BA3D9` | Candidate C1 tile (steel blue), top-left to bottom-right, with a white top highlight (14% → 0) |
| Tile gradient C2 | `#3D55E6` → `#1FB2E6` | Candidate C2 tile (not recoloured) |
| Login left panel | `#141a1e` | Charcoal form panel (set in `theme.css`, both themes) |
| Login field | `#1e282e` | Flat slate behind the illustration; the SVG background is exactly this colour |
| Login button | `#4a90c8` | Primary LOG IN button, white text (hover `#5a9dd2`, active `#3f80b6`) |
| Art blues | `#5b8fd0` `#8fb4e3` `#c7dbf3` `#e6eef8` | Lines, secondary fills, panel headers, panel faces in the login art |
| Art navy | `#1f3a78` | Monitor body, highlighted Edge node, text on panels |
| Art teal | `#4fb3a5` | The one accent: the highlighted hop and the LIVE dot |

## Usage notes

- The colour marks work unchanged on dark (`#0f1724`) and on white. Do not place them on mid-blue backgrounds; use the mono mark there.
- Mono marks take the text colour of their container: inline the SVG, or use it as a CSS mask (`mask: url(lynceus-mark-mono.svg) center/contain no-repeat; background: currentColor`). In an `<img>` tag `currentColor` resolves to black.
- Clear space around the mark: at least one quarter of its height. Minimum size 16 px; below 24 px use `favicon.svg` / `favicon-b.svg`.
- Wordmarks use live text: `font-family: 'Clarity City', 'Inter', 'Segoe UI', system-ui, …`, weight 600 (name) and 500 (tagline). When an SVG is loaded through `<img>` or `background-image`, page web fonts are not available to it, so the system fallback is used. Inline the SVG in the page if Clarity City must be used.
- Candidate C tiles carry their own background, so they need no dark/light variant. Glyph strokes are 4 units on a 64 grid (2 px at 32 px, 1 px at 16 px).
- Favicon: `<link rel="icon" type="image/svg+xml" href="static/brand/favicon.svg">`.
- Login art: show it with `object-fit: contain` (or `background: #1e282e url(login-art.svg) center/contain no-repeat`) on a container whose background is `#1e282e`; the field colour then continues past the SVG edges in any crop. There is no purple, magenta or glow in this version.
- The login art contains short English labels (Packet path, Tier-0, Edge, …) as live text with the same font stack.
- Do not recolour, rotate or add effects to the marks.
