{{- define "surya.labels" -}}
app.kubernetes.io/part-of: surya
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "surya.image" -}}
{{- $root := index . 0 -}}{{- $name := index . 1 -}}
{{- $d := index $root.Values.image.digest $name -}}
{{- if $d -}}{{ $root.Values.image.registry }}/{{ $name }}@{{ $d }}{{- else -}}{{ $root.Values.image.registry }}/{{ $name }}:{{ $root.Values.image.tag }}{{- end -}}
{{- end -}}

{{- define "surya.podSecurity" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "surya.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  runAsNonRoot: true
  capabilities: {drop: [ALL]}
{{- end -}}
