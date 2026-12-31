# agent-manager v11.4.11 avec reconnexion corrigée. Seul le programme est remplacé :
# le reste de l'image est celui d'UTMStack, déjà présent sur la VM.
# Code d'UTMStack et correctif : licence AGPL v3 (https://github.com/utmstack/UTMStack).
ARG BASE=agent-manager-origine:local
FROM golang:1.26-trixie AS compilation
ARG COMMIT=191ab18922686d6e6af64d20bb93cf064ec49c08
RUN git clone -q --depth 1 --branch v11.4.11 https://github.com/utmstack/UTMStack.git /src
WORKDIR /src
RUN test "$(git rev-parse HEAD)" = "$COMMIT"
COPY agent-stream.patch /tmp/
RUN git apply --check /tmp/agent-stream.patch && git apply /tmp/agent-stream.patch
WORKDIR /src/agent-manager
ENV GOAMD64=v1
RUN go test -p 2 -count=1 -run 'TestReconnectingAgent|TestDepartingHandler' -v ./agent/
RUN go build -p 2 -o /agent-manager .

FROM ${BASE}
COPY --from=compilation --chmod=755 /agent-manager /app/agent-manager
