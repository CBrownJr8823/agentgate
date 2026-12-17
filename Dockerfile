FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml requirements.txt README.md ./
COPY src ./src
COPY policies ./policies
COPY scenarios ./scenarios
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir . \
    && useradd --create-home agentgate
USER agentgate
ENTRYPOINT ["agentgate"]
CMD ["--help"]
