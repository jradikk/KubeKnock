# The images hold only static binaries, built before by "make images".
FROM scratch AS agent
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/agent /agent
COPY bin/linux-${TARGETARCH}/cni /usr/local/bin/cni-plugin
COPY bin/linux-${TARGETARCH}/sidecar /sidecar
ENTRYPOINT ["/agent"]

FROM scratch AS server
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/server /server
USER 65532:65532
ENTRYPOINT ["/server"]

FROM scratch AS controller
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/controller /controller
USER 65532:65532
ENTRYPOINT ["/controller"]

FROM scratch AS tool
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/tool /tool
COPY bin/linux-${TARGETARCH}/process.test bin/linux-${TARGETARCH}/datapath.test /
ENTRYPOINT ["/tool"]
