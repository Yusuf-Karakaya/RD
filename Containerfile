# Zafiyet Radarı — Red Hat UBI 9 tabanlı imaj (OpenShift'in rastgele UID kuralıyla uyumlu)
#   podman build -t vuln-radar -f Containerfile .
#   podman run --rm --env-file deploy/vuln-radar.env -v radar-state:/data:Z vuln-radar run
FROM registry.access.redhat.com/ubi9/python-312:latest

LABEL name="vuln-radar" \
      summary="Zafiyet Radarı: güvenlik bulgularını toplar, önceliklendirir ve anında bildirir"

WORKDIR /opt/app-root/src
COPY --chown=1001:0 vulnradar/ vulnradar/
COPY --chown=1001:0 config.toml ./

ENV VULNRADAR_STATE=/data/state.json \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 1001
ENTRYPOINT ["python3", "-m", "vulnradar"]
CMD ["run"]
