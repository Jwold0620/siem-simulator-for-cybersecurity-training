FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .
ENV SIEMSIM_SETTINGS=/app/settings.toml PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["siemsim", "serve"]
