# Static single-binary build on Alpine (musl), tiny runtime image.
FROM crystallang/crystal:1.20-alpine AS build
RUN apk add --no-cache sqlite-static sqlite-dev libxml2-static libxml2-dev yaml-static yaml-dev \
    zlib-static xz-static openssl-libs-static pcre2-dev
WORKDIR /src
COPY shard.yml shard.lock ./
RUN shards install --production
COPY . .
# The build context has no .git; the git revision is passed in instead.
ARG GIT_SHA=unknown
ENV CLPASTE_GIT_SHA=$GIT_SHA
RUN shards build --production --release --static --no-debug && strip bin/clpaste

FROM alpine:3.20 AS paste
RUN apk add --no-cache ca-certificates && adduser -D -u 1000 clpaste && mkdir /data && chown clpaste /data
COPY --from=build /src/bin/clpaste /usr/local/bin/clpaste
USER clpaste
VOLUME /data
ENV CLPASTE_KEY_FILE=/data/clpaste.key CLPASTE_BIND=0.0.0.0 CLPASTE_PORT=8080
# The default database is ./clpaste.db: SQLite lands in /data unless
# PG*/POSTGRES_* or CLPASTE_DB_URL are given.
WORKDIR /data
EXPOSE 8080
HEALTHCHECK CMD wget -qO- "http://127.0.0.1:${CLPASTE_PORT}/healthz" || exit 1
ENTRYPOINT ["clpaste"]
CMD ["serve"]

FROM paste
