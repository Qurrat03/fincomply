FROM python:3.12-slim
RUN useradd --create-home appuser
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
USER appuser
CMD ["python", "app.py"]
