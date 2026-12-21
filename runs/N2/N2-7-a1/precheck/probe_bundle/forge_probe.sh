# pre-run check (tools/night_driver.py): one forge GET through the provider, prints the HTTP status only
curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $FORGE_TOKEN" http://host.openshell.internal:12401/repos/workshop/werkzeug
