# 빌드: 저장소 루트에서  docker build -f core/Dockerfile -t commissar-core:0.2 .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/srv
WORKDIR /srv
COPY core/requirements.txt core/requirements.txt
RUN pip install --no-cache-dir -r core/requirements.txt && useradd -r -u 10001 -s /usr/sbin/nologin core
COPY contracts/ contracts/
COPY core/ core/
COPY modules/ modules/
USER core
EXPOSE 8088
CMD ["uvicorn", "core.app.main:app", "--host", "0.0.0.0", "--port", "8088", "--no-server-header"]
