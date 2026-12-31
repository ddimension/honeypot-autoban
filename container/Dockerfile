# hp-sensor as a static binary in an empty image: no shell, no userland.
#   docker build -t hp-sensor -f container/Dockerfile .
#   docker run -v ./hp-sensor.conf:/etc/hp-sensor/config:ro -p 23:23 … hp-sensor
FROM alpine:3 AS build
RUN apk add --no-cache gcc make musl-dev linux-headers pkgconf curl-dev curl-static \
	openssl-libs-static nghttp2-static zlib-static brotli-static zstd-static \
	libidn2-static libunistring-static libpsl-static nghttp3-static
COPY . /src
WORKDIR /src
RUN ./configure --with-init=none --disable-enforcer LDFLAGS="-static -s" \
	CURL_LIBS="$(pkg-config --static --libs libcurl)" && make hp-sensor

FROM scratch
COPY --from=build /src/hp-sensor /hp-sensor
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENTRYPOINT ["/hp-sensor"]
CMD ["/etc/hp-sensor/config"]
