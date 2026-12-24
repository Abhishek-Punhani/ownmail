# The image holds the program and the list of trusted certificate authorities, nothing else:
# no shell and no tools that an intruder could use.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
COPY deploy ./deploy
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w" -o /ownmail ./cmd/ownmail

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /ownmail /usr/local/bin/ownmail
ENV PATH=/usr/local/bin OWNMAIL_WAITS=1
WORKDIR /
USER 10001:10001
EXPOSE 2525 2993 2465 2582 2583
ENTRYPOINT ["ownmail"]
CMD ["serve", "-wait", "-dir", "/data", "-listen", ":2525", "-imap", ":2993", "-submit", ":2465", "-web", ":2582"]
