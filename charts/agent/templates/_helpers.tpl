{{- define "agent.name" -}}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{- end }}
{{- define "agent.apiVersion" -}}kubeknock.io/v1alpha1{{- end }}
{{- define "agent.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "agent.labels" -}}
{{ include "agent.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}
{{- define "agent.image" -}}
{{ .Values.image.repository }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ else }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ end }}
{{- end }}
{{- define "agent.controllerImage" -}}
{{ with .Values.controller.image }}{{ .repository }}{{ if .digest }}@{{ .digest }}{{ else }}:{{ .tag | default $.Chart.AppVersion }}{{ end }}{{ end }}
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
