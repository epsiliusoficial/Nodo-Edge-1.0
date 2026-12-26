ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY sandbox_runner.py /opt/nodo/sandbox_runner.py
RUN chmod 0555 /opt/nodo/sandbox_runner.py && mkdir -p /plugin && chmod 0555 /opt/nodo
USER 65534:65534
WORKDIR /plugin
ENTRYPOINT ["python", "-I", "-S", "/opt/nodo/sandbox_runner.py"]
