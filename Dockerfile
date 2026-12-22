# Keep the Rust version equal to rust-toolchain.toml, or rustup downloads it during the build.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS build
WORKDIR /app
COPY . .
# The startup log shows this commit. A build without it logs `unknown`.
ARG GIT_SHA
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:532c7a94f9e96ba9db75eb9388f4227751131c7cb0a411d1a8521af4096135de
COPY --from=build /app/target/release/axolotl /usr/local/bin/axolotl
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/axolotl"]
