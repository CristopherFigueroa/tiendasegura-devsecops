pipeline {
    agent any

    environment {
        PATH = "C:\\Users\\EQUIPO\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin;${env.PATH}"
        IMAGE_NAME = "tiendasegura"
        CONTAINER_NAME = "tiendasegura-prod"
        PORT = "5000"
    }

    stages {
        stage('1. Checkout y Trazabilidad') {
            steps {
                checkout scm
                bat 'git log -n 3 --oneline'
            }
        }

        stage('2. Construccion (Docker Build)') {
            steps {
                bat "docker build -t %IMAGE_NAME%:%BUILD_NUMBER% -t %IMAGE_NAME%:latest ."
            }
        }

        stage('3. Pruebas y Verificacion de Salud') {
            steps {
                bat """
                    docker rm -f tiendasegura-test 2>nul || exit /b 0
                    docker run -d --name tiendasegura-test -p 5001:5000 -e DEBUG_METRICS=1 %IMAGE_NAME%:%BUILD_NUMBER%
                    ping -n 7 127.0.0.1 >nul
                    curl --retry 5 --retry-delay 2 -f http://localhost:5001/health
                """
            }
        }

        stage('4. Pruebas Automatizadas de Seguridad (OWASP ZAP)') {
            steps {
                bat """
                    if not exist "%WORKSPACE%\\zap-report" mkdir "%WORKSPACE%\\zap-report"
                    docker run --rm -v "%WORKSPACE%\\zap-report:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5001 -r zap_report.html || exit /b 0
                """
            }
            post {
                always {
                    archiveArtifacts artifacts: 'zap-report/zap_report.html', allowEmptyArchive: true
                    bat 'docker rm -f tiendasegura-test 2>nul || exit /b 0'
                }
            }
        }

        stage('5. Despliegue a Produccion') {
            steps {
                bat """
                    docker rm -f %CONTAINER_NAME% 2>nul || exit /b 0
                    docker run -d --name %CONTAINER_NAME% --restart unless-stopped -p %PORT%:5000 -e DEBUG_METRICS=1 %IMAGE_NAME%:%BUILD_NUMBER%
                    ping -n 6 127.0.0.1 >nul
                    curl --retry 5 --retry-delay 2 -f http://localhost:%PORT%/health
                """
            }
        }
    }
}