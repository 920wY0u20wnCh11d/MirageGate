FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/miragegate-ioc ./cmd/miragegate-ioc

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=build /out/miragegate-ioc /miragegate-ioc
ENTRYPOINT ["/miragegate-ioc"]
