# Vendor every dependency at build time: there is no outbound network at run time.
FROM python:3.12-alpine
WORKDIR /app
COPY app.py ./
RUN mkdir -p /app/data
ENV PORT=8080
ENV EXPOSURE_DATA_DIR=/app/data
EXPOSE 8080
CMD ["python", "-u", "app.py"]
