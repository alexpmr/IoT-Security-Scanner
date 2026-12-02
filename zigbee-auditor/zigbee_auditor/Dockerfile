# Imagem Python oficial (multi-arquitetura). Só biblioteca padrão; nada para instalar.
FROM python:3.12-alpine
WORKDIR /app
COPY app/zbaudit /app/zbaudit
ENV PYTHONUNBUFFERED=1
CMD ["python3", "-m", "zbaudit", "addon"]
