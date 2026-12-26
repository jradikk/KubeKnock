# Both images hold only static binaries, built before by "make images".
FROM scratch AS agent
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/agent /agent
COPY bin/linux-${TARGETARCH}/cni /usr/local/bin/cni-plugin
ENTRYPOINT ["/agent"]

FROM scratch AS tool
ARG TARGETARCH
COPY bin/linux-${TARGETARCH}/tool /tool
ENTRYPOINT ["/tool"]
