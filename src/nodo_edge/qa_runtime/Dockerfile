ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
RUN python -m pip install --no-cache-dir --disable-pip-version-check pytest==9.2.0
COPY qa_runner.py /opt/nodo/qa_runner.py
RUN chmod 0555 /opt/nodo/qa_runner.py && mkdir -p /workspace && chmod 0555 /opt/nodo /workspace
USER 65534:65534
WORKDIR /workspace
ENTRYPOINT ["python", "-I", "/opt/nodo/qa_runner.py"]
