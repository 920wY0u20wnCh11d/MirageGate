# Hardened non-root OpenResty edge.
FROM openresty/openresty:1.31-alpine@sha256:604c8c67ac5531f564c4ad282a8c3bb137c5a5ecb6caefb6e4354fae9d96b637

RUN addgroup -g 10001 -S mirage && \
    adduser -S -D -H -u 10001 -G mirage mirage

COPY nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY lua /opt/miragegate/lua

RUN chmod 0644 /usr/local/openresty/nginx/conf/nginx.conf && \
    find /opt/miragegate/lua -type f -exec chmod 0644 {} + && \
    find /opt/miragegate/lua -type d -exec chmod 0755 {} + && \
    chmod -R a+rX /opt/miragegate

USER 10001:10001
EXPOSE 8080 8443
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/openresty/bin/openresty", "-g", "daemon off;"]
