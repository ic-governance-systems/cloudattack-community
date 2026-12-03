# The runtime image deliberately uses scratch and copies the already qualified
# release executable. The Go engine is not rebuilt inside the container.
FROM scratch
ARG TARGETARCH
ARG VERSION
ARG REVISION
COPY --chmod=0555 container/cloudattack-${TARGETARCH} /cloudattack
COPY --chmod=0444 LICENSE /LICENSE
COPY --chmod=0444 THIRD_PARTY_NOTICES.md /THIRD_PARTY_NOTICES.md
LABEL org.opencontainers.image.version=${VERSION} \
      org.opencontainers.image.revision=${REVISION}
USER 65532:65532
ENTRYPOINT ["/cloudattack"]
