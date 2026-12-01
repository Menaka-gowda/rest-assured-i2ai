FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PORT=8500
EXPOSE 8500

CMD ["python3", "-m", "ui", "--cloud"]
