# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/souqposture ./cmd/souqposture

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/souqposture /usr/local/bin/souqposture
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/souqposture"]
