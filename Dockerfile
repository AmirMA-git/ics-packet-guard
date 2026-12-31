FROM alpine:3.20 AS builder
RUN apk add --no-cache g++ make
WORKDIR /build
COPY include/ include/
COPY src/ src/
COPY Makefile .
RUN make && ./ot-sentinel --self-test

FROM alpine:3.20
RUN apk add --no-cache libstdc++
WORKDIR /app
COPY --from=builder /build/ot-sentinel /usr/local/bin/ot-sentinel
ENTRYPOINT ["ot-sentinel"]
CMD ["--help"]
