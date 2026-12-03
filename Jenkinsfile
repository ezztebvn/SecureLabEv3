// Pipeline CI/CD con seguridad integrada (Evaluación Parcial 3 - OCY1102).
// Etapas: build -> pruebas de seguridad (SAST + dependencias) -> despliegue -> DAST (OWASP ZAP).
pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Build - preparar entorno') {
            steps {
                sh '''
                    python3 -m venv .venv
                    . .venv/bin/activate
                    pip install --quiet --upgrade pip
                    pip install --quiet -r requirements.txt
                '''
            }
        }

        stage('SAST - Bandit (análisis de código)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pip install --quiet bandit
                    # No rompe el build; genera el reporte para evidenciar la revisión.
                    bandit -r app.py -f html -o bandit-report.html || true
                    bandit -r app.py || true
                '''
            }
        }

        stage('Dependencias - pip-audit (SCA)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pip install --quiet pip-audit
                    pip-audit -r requirements.txt -f json -o pip-audit.json || true
                    pip-audit -r requirements.txt || true
                '''
            }
        }

        stage('Build imagen Docker') {
            steps {
                sh 'docker build -t securedev-app:ci .'
            }
        }

        stage('Deploy - entorno de staging') {
            steps {
                sh '''
                    docker rm -f securedev-ci || true
                    SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
                    docker run -d --name securedev-ci \
                        -e SECRET_KEY=$SECRET_KEY \
                        -p 8001:8000 securedev-app:ci
                    # Espera a que la app responda
                    sleep 8
                '''
            }
        }

        stage('DAST - OWASP ZAP (escaneo dinámico)') {
            steps {
                sh '''
                    docker rm -f zap-scan || true
                    # Escaneo baseline contra la app desplegada en staging (puerto 8001).
                    docker run --name zap-scan \
                        --add-host=host.docker.internal:host-gateway \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-baseline.py -t http://host.docker.internal:8001 -r zap-report.html || true
                    # Copiar el reporte al workspace para archivarlo.
                    docker cp zap-scan:/zap/wrk/zap-report.html zap-report.html || true
                    docker rm zap-scan || true
                '''
            }
        }
    }

    post {
        always {
            // Publica los reportes de seguridad como evidencia del pipeline.
            archiveArtifacts artifacts: 'bandit-report.html, pip-audit.json, zap-report.html', allowEmptyArchive: true
            sh 'docker rm -f securedev-ci || true'
        }
    }
}
