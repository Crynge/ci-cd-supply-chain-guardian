FROM python:3.12-slim@sha256:a7f4f0cb5f5ab11b2ddf364fbf698713cb9f64d3735e1f857f39d5af5a4d4fad
WORKDIR /service
COPY . .
RUN pip install -r package/requirements.txt
CMD ["uvicorn", "main:app"]

