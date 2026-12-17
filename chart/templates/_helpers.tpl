{{- define "stratum.sandbox" -}}
securityContext:
  readOnlyRootFilesystem: {{ .Values.readOnlyRootFilesystem }}
  allowPrivilegeEscalation: false
  capabilities: {drop: ["ALL"]}
envFrom:
  {{- if .Values.runtime }}
  - configMapRef: {name: stratum-runtime}
  {{- end }}
  - secretRef: {name: {{ .Values.existingSecret | quote }} }
{{- end }}

{{- define "stratum.mounts" -}}
- {name: {{ .role }}-tmp, mountPath: /tmp}
- {name: {{ .role }}-state, mountPath: /state}
{{- if .values.logTlsSecret }}
- {name: log-tls, mountPath: /logging-tls, readOnly: true}
{{- end }}
{{- end }}

{{- define "stratum.volumes" -}}
{{- range .roles }}
- {name: {{ . }}-tmp, emptyDir: {}}
{{- if and (eq . "api") $.values.apiStateClaim }}
- name: api-state
  persistentVolumeClaim: {claimName: {{ $.values.apiStateClaim | quote }} }
{{- else }}
- {name: {{ . }}-state, emptyDir: {}}
{{- end }}
{{- end }}
{{- if .values.logTlsSecret }}
- name: log-tls
  secret:
    secretName: {{ .values.logTlsSecret | quote }}
    defaultMode: 0440
{{- end }}
{{- end }}
