# The server uses only Go's standard library, so nothing is downloaded here.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/airbridge-relay .

FROM alpine:3.20
RUN adduser -D -H -u 65532 relay
COPY --from=build /out/airbridge-relay /usr/local/bin/airbridge-relay
USER 65532
EXPOSE 8080 9443
ENTRYPOINT ["/usr/local/bin/airbridge-relay"]
