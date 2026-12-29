FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 guardrails && \
    useradd --system --uid 10001 --gid guardrails --home /app --shell /usr/sbin/nologin guardrails

WORKDIR /app
COPY pyproject.toml README.md ./
COPY guardrails ./guardrails
COPY evals ./evals

RUN pip install --no-cache-dir --no-deps .

USER 10001:10001
ENTRYPOINT ["agent-guardrails"]
CMD ["scan", "README.md", "--format", "json"]
