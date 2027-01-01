# Build context is the repository ROOT (see the `build-threat-intel-sync` job
# in .github/workflows/ci.yml and /.dockerignore for what the context
# carries). go.mod replaces libs/indicator with the in-tree copy, so that
# module has to be inside the context or `go mod download` cannot resolve the
# graph. libs/events is not copied: this service does not use the event
# contract, and copying it would invalidate the dependency layer whenever the
# contract changed, for no reason.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Module graph first so dependency download caches independently of sources.
COPY libs/indicator/ libs/indicator/
COPY apps/threat-intel-sync/go.mod apps/threat-intel-sync/go.sum apps/threat-intel-sync/
WORKDIR /src/apps/threat-intel-sync
RUN go mod download

COPY apps/threat-intel-sync/ .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /threat-intel-sync ./cmd/threat-intel-sync

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=build /threat-intel-sync /threat-intel-sync

EXPOSE 8083

USER nonroot:nonroot

ENTRYPOINT ["/threat-intel-sync"]
