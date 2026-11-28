FROM golang:1.27.4-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
ENV CGO_ENABLED=0
RUN go test -p 2 ./... && go build -trimpath -ldflags="-s -w" -o /out/user-limiter .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/user-limiter /user-limiter
USER 65532:65532
ENTRYPOINT ["/user-limiter"]
