# syntax=docker/dockerfile:1

# Alpine builds against musl, so the result is one fully static binary.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src

# Build dependencies first so they are cached across source changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

# CA certificates are compiled in (webpki-roots); nothing else is needed.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/fun-with-imap /fun-with-imap
ENV PORT=8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/fun-with-imap"]
