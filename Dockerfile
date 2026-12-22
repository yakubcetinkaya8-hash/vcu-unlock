FROM python:3.12-slim
WORKDIR /app
COPY cloud.py index.html ./
COPY download/ ./download/
ENV PORT=10000 NYX_REPORTS=/tmp/nyxride_reports
EXPOSE 10000
CMD ["python", "cloud.py"]
