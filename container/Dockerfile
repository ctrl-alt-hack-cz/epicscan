# Provide a locally verified Python 3.11+ base. No dependency downloads.
ARG PYTHON_BASE=local/python-base:verified
FROM ${PYTHON_BASE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
COPY epicscan/ /app/epicscan/
COPY tests/ /app/tests/
COPY examples/ /app/examples/
COPY review.schema.json /app/
USER 10001:10001
ENTRYPOINT ["python", "-m", "epicscan"]
CMD ["--help"]
