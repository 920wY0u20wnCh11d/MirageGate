FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -o /out/miragegate-ioc ./cmd/miragegate-ioc

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=build /out/miragegate-ioc /miragegate-ioc
ENTRYPOINT ["/miragegate-ioc"]
