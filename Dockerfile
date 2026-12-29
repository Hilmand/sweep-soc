# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN groupadd -r sweepsoc && useradd -r -g sweepsoc -m sweepsoc
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p output data && chown -R sweepsoc:sweepsoc /app
USER sweepsoc
ENTRYPOINT ["python3", "sweep-soc.py"]
CMD ["--help"]
