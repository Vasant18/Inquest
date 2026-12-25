FROM golang:1.27.4 AS build
ARG VERSION=dev
ARG COMMIT=
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X github.com/Vasant18/inquest/internal/buildinfo.Version=${VERSION} -X github.com/Vasant18/inquest/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/ ./cmd/inquest ./cmd/inquest-sim ./cmd/inquest-eval

FROM alpine:3.22
RUN adduser -D -u 10001 inquest && mkdir -p /work && chown inquest /work
COPY --from=build /out/inquest /out/inquest-sim /out/inquest-eval /usr/local/bin/
USER inquest
WORKDIR /work
ENTRYPOINT ["inquest"]
