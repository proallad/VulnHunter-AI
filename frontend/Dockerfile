FROM nginx:stable-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY *.html /usr/share/nginx/html/
COPY assets/ /usr/share/nginx/html/assets/
# Rewrite development-only API origins in the image; local sources stay unchanged.
RUN find /usr/share/nginx/html -type f \( -name '*.html' -o -name '*.js' \) \
    -exec sed -i -E \
    -e 's#((const|let|var)[[:space:]]+[A-Za-z_$][A-Za-z0-9_$]*[[:space:]]*=[[:space:]]*)"http://(localhost|127\.0\.0\.1):800[01]"#\1window.location.origin#g' \
    -e "s#((const|let|var)[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*)'http://(localhost|127\.0\.0\.1):800[01]'#\1window.location.origin#g" \
    -e 's#http://(localhost|127\.0\.0\.1):800[01]/#/#g' {} +
EXPOSE 8080
