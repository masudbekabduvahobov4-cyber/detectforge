FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN useradd -m app && chown -R app /app
USER app
EXPOSE 8000
CMD ["sh", "-c", "python -m detectforge scan && python -m detectforge serve --host 0.0.0.0"]
