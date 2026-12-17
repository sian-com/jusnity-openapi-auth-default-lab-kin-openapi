FROM golang:1.25-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/lab-api .

FROM alpine:3.22
RUN adduser -D -H -u 10001 labuser
COPY --from=build /out/lab-api /usr/local/bin/lab-api
COPY openapi.json /app/openapi.json
COPY data /app/data
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lab-api"]
