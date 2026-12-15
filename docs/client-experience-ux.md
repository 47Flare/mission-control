# Mission Control client UI contract

**Scope:** presentation-only styles for authenticated client pages in the modular Core shell and the older standalone client services view. The modular dashboard loads the stylesheet only for a client identity; the standalone view is itself an account-context client route. The stylesheet is served by the identity-gated `/dashboard/client-experience.css` endpoint. It adds no route, permission, service, entitlement, or data behavior.

## Shared tokens

`client_base.html` owns the existing theme variables. Use these instead of fixed palette values:

- `--bg`, `--panel`: page and surface backgrounds.
- `--text`, `--muted`: primary and secondary text.
- `--line`: borders and dividers.
- `--accent`: selected and interactive emphasis.

The client-only design is scoped below `body.client-experience` so admin pages that inherit `client_base.html` or the modular dashboard template remain unchanged. The standalone legacy view uses the narrower `body.client-experience-standalone` scope and loads the host preferences script for the existing persisted theme and language settings.

## Reusable patterns

- `.group`: bordered section or card; use a heading and a concise explanation.
- `.list`: vertical list container with consistent gaps.
- `.client-row`: responsive summary row or linked item; place the primary label first and status/action second. Long identifiers wrap.
- `.pill`: compact status or metadata chip. Keep the text meaningful without color.
- `.status`: textual status badge; color remains supplementary.
- `.checks`: grouped checkbox options with full label hit targets.
- `.table-scroll`: optional narrow-screen scrolling wrapper around a genuinely tabular dataset.
- `.overview` / `.overview-card`: short account overview actions.
- `.form-grid`: labelled form fields; one column on narrow viewports.
- `[role="alert"]` or `.error`: visible error treatment; keep the actual reason text in the accessible DOM.

Example for a list of aliases belonging to an already-authorized mailbox:

```html
<section class="client-row" aria-labelledby="mailbox-aliases-title">
  <div>
    <h3 id="mailbox-aliases-title">Endereços adicionais</h3>
    <ul class="list">
      <li class="pill"><code>apoio@example.test</code></li>
    </ul>
  </div>
</section>
```

The owning plugin must filter values through its current account, service, mailbox, and resource authorization before rendering. For an empty list, state that no additional addresses are associated; do not imply an operational failure. If rendering an identifier that may be long, preserve wrapping with `overflow-wrap:anywhere` and avoid fixed-width columns.

## Interaction requirements

- Keep semantic headings, labels, links, and buttons; do not make a non-interactive card clickable.
- All controls retain a visible `:focus-visible` outline and a 44px minimum control height.
- Status must include text; color is supplementary.
- Layout collapses at mobile widths and honors `prefers-reduced-motion`.
- Use `data-pt` / `data-en` for locale-sensitive compact labels when the page loads the host preferences script. Do not create plugin-local theme or language persistence.
