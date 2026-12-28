{{- define "agent.name" -}}{{ .Values.fullnameOverride | default .Release.Name | trunc 50 | trimSuffix "-" }}{{- end }}
{{- define "agent.apiVersion" -}}kubeknock.io/v1alpha1{{- end }}
{{- /* Agents of any namespace need the full name, so the address may be a template. */ -}}
{{- define "agent.serverAddress" -}}{{ tpl .Values.server.address . }}{{- end }}
{{- define "agent.clusterName" -}}
{{ required "cluster.name is required" (.Values.cluster.name | default (.Values.global).clusterName) }}
{{- end }}
{{- /* Not .Chart.Name, which is an alias if this is a part of another chart. */ -}}
{{- define "agent.selector" -}}
app.kubernetes.io/name: kubeknock-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "agent.labels" -}}
{{ include "agent.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: kubeknock-agent-{{ .Chart.Version }}
{{- end }}
{{- define "agent.image" -}}
{{ .Values.image.repository }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ else }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ end }}
{{- end }}
{{- define "agent.controllerImage" -}}
{{ with .Values.controller.image }}{{ .repository }}{{ if .digest }}@{{ .digest }}{{ else }}:{{ .tag | default $.Chart.AppVersion }}{{ end }}{{ end }}
{{- end }}
{{- /* Not empty if any namespace uses this mode. */ -}}
{{- define "agent.sidecars" -}}
{{- if or (eq .Values.agentMode.default "sidecar") (has "sidecar" (values .Values.agentMode.namespaces)) }}yes{{ end }}
{{- end }}
{{- define "agent.daemonset" -}}
{{- if or (ne .Values.agentMode.default "sidecar") (has "daemonset" (values .Values.agentMode.namespaces)) }}yes{{ end }}
{{- end }}
{{- define "agent.sidecarNamespaces" -}}
{{- $listed := list }}
{{- range $ns, $mode := .Values.agentMode.namespaces }}
{{- if and (eq $mode "sidecar") (or (eq $ns "kube-system") (eq $ns $.Release.Namespace)) }}
{{- fail (printf "agentMode.namespaces: %s never gets sidecars" $ns) }}
{{- end }}
{{- if ne $mode $.Values.agentMode.default }}{{ $listed = append $listed $ns }}{{ end }}
{{- end }}
matchExpressions:
  - key: kubernetes.io/metadata.name
    {{- if eq .Values.agentMode.default "sidecar" }}
    operator: NotIn
    values: {{ concat (list "kube-system" .Release.Namespace) $listed | uniq | toJson }}
    {{- else }}
    operator: In
    values: {{ $listed | toJson }}
    {{- end }}
{{- end }}
{{- /* The settings that both kinds of agent share. */ -}}
{{- define "agent.config" -}}
apiVersion: {{ include "agent.apiVersion" . }}
kind: AgentConfig
cluster:
  name: {{ include "agent.clusterName" . | quote }}
  resolvers: {{ toJson .Values.cluster.resolvers }}
agent:
  mode: {{ .Values.agentMode.default }}
  namespaceModes: {{ toJson .Values.agentMode.namespaces }}
  {{- if .Values.server.address }}
  {{- if or .Values.rules .Values.existingRulesConfigMap }}
  {{- fail "rules and existingRulesConfigMap cannot be used with server.address" }}
  {{- end }}
server:
  address: {{ include "agent.serverAddress" . | quote }}
  caFile: /etc/server-ca/ca.crt
  tokenFile: /var/run/secrets/server/token
sync:
  interval: {{ .Values.server.syncInterval }}
  {{- else }}
  rulesDir: /etc/rules
  {{- end }}
defaults:
  mode: {{ .Values.defaults.mode }}
  onUnmatched: {{ .Values.defaults.onUnmatched | quote }}
  failurePolicy: {{ .Values.defaults.failurePolicy }}
  namespaceFailurePolicy: {{ toJson .Values.defaults.namespaceFailurePolicy }}
hold: {{ toJson .Values.hold }}
datapath:
  conntrackMarkMask: {{ .Values.datapath.conntrackMarkMask | quote }}
  processAttribution: {{ .Values.datapath.processAttribution }}
logging:
  level: {{ .Values.logging.level }}
  aggregationInterval: {{ .Values.logging.aggregationInterval }}
  {{- with .Values.logging.otlp }}
  {{- if .enabled }}
  otlp:
    enabled: true
    endpoint: {{ required "logging.otlp.endpoint is required" .endpoint | quote }}
    ca: {{ .caCert | quote }}
  {{- end }}
  {{- end }}
{{- end }}
{{- define "agent.serverMounts" -}}
- name: server-ca
  mountPath: /etc/server-ca
  readOnly: true
- name: server-token
  mountPath: /var/run/secrets/server
  readOnly: true
{{- end }}
{{- define "agent.serverVolumes" -}}
- name: server-ca
  configMap:
    name: {{ .Values.server.existingCAConfigMap | default (printf "%s-server-ca" (include "agent.name" .)) }}
# Good only for enrolling with the server, not for the Kubernetes API.
- name: server-token
  projected:
    defaultMode: 0400
    sources:
      - serviceAccountToken:
          audience: kubeknock-server
          expirationSeconds: 3600
          path: token
{{- end }}
