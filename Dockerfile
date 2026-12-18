FROM golang:1.26 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/subjectmap ./cmd/subjectmap

FROM alpine:3.22

WORKDIR /app
COPY --from=build /out/ /app/

# Stable entrypoints with aliases for existing deployment scripts.
ARG SERVER_BUILD_ID=zenmind
RUN addgroup -S "$SERVER_BUILD_ID" && adduser -S -G "$SERVER_BUILD_ID" "$SERVER_BUILD_ID" \
    && mkdir -p /data && chown -R "$SERVER_BUILD_ID:$SERVER_BUILD_ID" /data \
    && ln -s server "$SERVER_BUILD_ID-server" && ln -s subjectmap "$SERVER_BUILD_ID-subjectmap"
USER ${SERVER_BUILD_ID}

ENV BRAND_CONFIG_FILE=/configs/brand.yaml
EXPOSE 8080
ENTRYPOINT ["/app/server"]
