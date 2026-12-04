# ui-mark

A quiet sign in the Trinity UI that the Determinity add-on is installed: in the top bar, "Trinity" stays exactly as
it is, with a small "with Determinity" and the Determinity mark under it (light and dark). Trinity's own name, logo
and colours stay as they are, and the stock frontend image is not changed.

How: the frontend's nginx (stock image) reads `/etc/nginx/conf.d/*.conf`. This component mounts one conf file that
adds a stylesheet link before `</head>`, and the stylesheet itself. Both are read-only mounts set in
`docker-compose.determinity-ui-mark.yml`, which the `trinity` wrapper adds only when it is present.

Install: `./install.sh --trinity-dir DIR` (ui-mark is in the default set), then `trinity up -d --force-recreate frontend`.
After changing either file, recreate the frontend the same way (a bind-mounted file follows the old copy until then)
and bump `?v=` in the conf when the CSS changes (the stock frontend caches CSS for a year).
Remove: `./install.sh --uninstall` (or delete `DIR/ui-mark/` and `DIR/docker-compose.determinity-ui-mark.yml`),
then `trinity up -d frontend`.

If a future Trinity frontend changes its HTML so that `</head>` is missing, or its top bar markup, nothing is replaced
or matched: no mark, no broken page.
