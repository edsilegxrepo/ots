FROM docker.io/library/golang:1.27-alpine AS builder

COPY --from=ghcr.io/<repo>/pnpm:<version> . /

ENV CGO_ENABLED=0 \
    GOPATH=/go \
    NODE_ENV=production

COPY . /src/ots
WORKDIR /src/ots

RUN set -ex \
 && apk --no-cache add \
      curl \
      git \
      make \
      nodejs-current \
      npm \
      tar \
      unzip \
 && make build-local


FROM scratch

LABEL org.opencontainers.image.authors='Knut Ahlers <knut@ahlers.me>' \
    org.opencontainers.image.version='<version>' \
    org.opencontainers.image.url='https://github.com/<repo>/ots/pkgs/container/ots' \
    org.opencontainers.image.documentation='https://github.com/<repo>/ots/wiki' \
    org.opencontainers.image.source='https://github.com/<repo>/ots' \
    org.opencontainers.image.licenses='Apache-2.0'

COPY --from=builder /src/ots/testfiles/bin/ots /usr/local/bin/ots

EXPOSE 3000

USER 1000:1000

ENTRYPOINT ["/usr/local/bin/ots"]
