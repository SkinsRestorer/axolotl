# Keep the Rust version equal to rust-toolchain.toml, or rustup downloads it during the build.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /app
COPY . .
# The startup log shows this commit. A build without it logs `unknown`.
ARG GIT_SHA
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:532c7a94f9e96ba9db75eb9388f4227751131c7cb0a411d1a8521af4096135de
COPY --from=build /app/target/release/axolotl /usr/local/bin/axolotl
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/axolotl"]
