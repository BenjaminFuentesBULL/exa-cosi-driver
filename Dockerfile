# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS=linux TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/exa-cosi-driver ./cmd/exa-cosi-driver

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="exascaler-cosi-driver" \
      org.opencontainers.image.description="COSI driver for DDN EXAScaler S3 Data Services" \
      org.opencontainers.image.source="https://github.com/DDNStorage/exa-cosi-driver" \
      org.opencontainers.image.vendor="DDN and Bull" \
      org.opencontainers.image.authors="Benjamin Fuentes (Bull) <benjamin.fuentes@bull.com>" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/exa-cosi-driver /exa-cosi-driver
USER 65532:65532
ENTRYPOINT ["/exa-cosi-driver"]
