FROM python:3.12-alpine
RUN adduser -D kirra
WORKDIR /app
COPY app.py ./
COPY assets ./assets
COPY config.example.json ./config.json
RUN chown -R kirra /app
USER kirra
EXPOSE 8767 5514/udp 5514/tcp 2055/udp 6343/udp 1162/udp
CMD ["python3", "app.py"]
