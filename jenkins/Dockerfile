# Imagen de Jenkins para el laboratorio, con Python y cliente Docker incluidos,
# para poder ejecutar Bandit, pip-audit, construir imágenes y correr OWASP ZAP.
FROM jenkins/jenkins:lts-jdk17

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        docker.io \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Para el laboratorio local se ejecuta como root para poder usar el socket de
# Docker montado sin problemas de permisos. (No recomendado en producción.)
