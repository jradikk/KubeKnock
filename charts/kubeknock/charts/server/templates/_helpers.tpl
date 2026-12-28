{{- define "server.name" -}}{{ .Values.fullnameOverride | default .Release.Name | trunc 50 | trimSuffix "-" }}{{- end }}
{{- define "server.apiVersion" -}}kubeknock.io/v1alpha1{{- end }}
{{- /* Not .Chart.Name, which is an alias if this is a part of another chart. */ -}}
{{- define "server.selector" -}}
app.kubernetes.io/name: kubeknock-server
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "server.labels" -}}
{{ include "server.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: kubeknock-server-{{ .Chart.Version }}
{{- end }}
{{- define "server.image" -}}
{{ .Values.image.repository }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ else }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ end }}
{{- end }}
{{- define "server.url" -}}
{{- if or .Values.url .Values.oidc.url }}{{ .Values.url | default .Values.oidc.url }}
{{- else if .Values.ingress.enabled }}https://{{ required "ingress.host is required" .Values.ingress.host }}{{ end }}{{- end }}
{{- define "server.keySecret" -}}{{ .Values.secretKey.existingSecret | default (printf "%s-key" (include "server.name" .)) }}{{- end }}
{{- define "server.databaseSecret" -}}{{ .Values.database.existingSecret | default (printf "%s-db" (include "server.name" .)) }}{{- end }}
{{- define "server.caSecret" -}}{{ .Values.ca.existingSecret | default (printf "%s-ca" (include "server.name" .)) }}{{- end }}
{{- define "server.adminSecret" -}}{{ .Values.bootstrapAdmin.existingSecret | default (printf "%s-admin" (include "server.name" .)) }}{{- end }}
