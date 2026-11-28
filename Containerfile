# Build:  podman build -t check-certs --build-arg VERSION=v1.2.3 .
# Run:    podman run -d --name check-certs -p 8080:8080 \
#           -v ./urls.txt:/data/urls.txt:ro,Z check-certs
# Then open http://localhost:8080/
#
# Options given after the image name are passed to check-certs, e.g.
#   podman run ... check-certs -timeout 5s -concurrency 20 -exclude-errors
#
# Check results are cached for 10 minutes (-cache-ttl) and the page has a
# "Refresh now" button. The URL file is re-read on every page load, so adding or
# removing URLs in the host file shows up on the next load without a restart.

FROM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
ARG VERSION=dev
RUN go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/check-certs .

# distroless/static has CA certificates (needed for the trust check) and a
# non-root user, and nothing else.
FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/check-certs /usr/local/bin/check-certs
EXPOSE 8080
USER nonroot
# Options from "podman run" are appended to these; a repeated option's last
# value wins, so even -file and -listen can be overridden.
ENTRYPOINT ["/usr/local/bin/check-certs", "-serve", "-file", "/data/urls.txt"]
