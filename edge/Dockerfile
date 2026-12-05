FROM openresty/openresty:1.31-alpine

RUN addgroup -g 10001 -S mirage && adduser -S -D -H -u 10001 -G mirage mirage

WORKDIR /etc/nginx
COPY nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY lua /opt/miragegate/lua

USER 10001:10001
