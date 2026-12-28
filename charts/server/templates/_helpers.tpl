{{- define "server.name" -}}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{- end }}
{{- define "server.apiVersion" -}}kubeknock.io/v1alpha1{{- end }}
{{- define "server.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "server.labels" -}}
{{ include "server.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}
{{- define "server.image" -}}
{{ .Values.image.repository }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ else }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ end }}
{{- end }}
{{- define "server.url" -}}{{ .Values.url | default .Values.oidc.url }}{{- end }}
{{- define "server.keySecret" -}}{{ .Values.secretKey.existingSecret | default (printf "%s-key" (include "server.name" .)) }}{{- end }}
{{- define "server.caSecret" -}}{{ .Values.ca.existingSecret | default (printf "%s-ca" (include "server.name" .)) }}{{- end }}
{{- define "server.adminSecret" -}}{{ .Values.bootstrapAdmin.existingSecret | default (printf "%s-admin" (include "server.name" .)) }}{{- end }}
