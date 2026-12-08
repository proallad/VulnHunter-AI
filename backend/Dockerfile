FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN groupadd --gid 10001 appuser && useradd --uid 10001 --gid 10001 --no-create-home appuser \
    && mkdir -p /app/data && chown 10001:10001 /app/data
COPY requirements.docker.txt ./
RUN python -m pip install --no-cache-dir -r requirements.docker.txt && python -m pip check
COPY --chown=10001:10001 app/ ./app/
COPY --chown=10001:10001 tests/ ./tests/
COPY --chown=10001:10001 active_config.json ./active_config.json
USER 10001:10001
EXPOSE 8001
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
