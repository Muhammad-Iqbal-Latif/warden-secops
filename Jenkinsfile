pipeline {
    agent any

    parameters {
        string(name: 'DOCKERHUB_USER', defaultValue: 'iqbal1512', description: 'DockerHub username for image tagging and push')
        string(name: 'APP_VERSION', defaultValue: 'v1.0.0', description: 'Application release version displayed in WARDEN UI')
        booleanParam(name: 'ENABLE_HPA', defaultValue: true, description: 'Apply HorizontalPodAutoscaler manifests in Stage 6')
        booleanParam(name: 'RUN_CLEANUP', defaultValue: true, description: 'Execute Stage 8 automated cleanup after verification delay')
        string(name: 'CLEANUP_DELAY_SECONDS', defaultValue: '300', description: 'Delay in seconds before Stage 8 cleanup executes')
    }

    environment {
        DOCKERHUB_CREDS = credentials('dockerhub-creds')
        DOCKERHUB_USER  = "${params.DOCKERHUB_USER ?: 'iqbal1512'}"
        APP_VERSION     = "${params.APP_VERSION ?: 'v1.0.0'}"
        ENABLE_HPA      = "${params.ENABLE_HPA == null ? true : params.ENABLE_HPA}"
        IMAGE_TAG       = "${env.BUILD_NUMBER}"
        INTEL_IMAGE     = "${params.DOCKERHUB_USER ?: 'iqbal1512'}/warden-intel-service"
        SCANNER_IMAGE   = "${params.DOCKERHUB_USER ?: 'iqbal1512'}/warden-scanner-service"
        PORTAL_IMAGE    = "${params.DOCKERHUB_USER ?: 'iqbal1512'}/warden-web-portal"
    }

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }

    stages {
        // =====================================================================
        // STAGE 1: CODE FETCH STAGE [3 Marks]
        // =====================================================================
        stage('1. Code Fetch') {
            steps {
                script {
                    echo '=== STAGE 1: RETRIEVING SOURCE CODE FROM GITHUB ==='
                    checkout scm
                    sh '''
                        echo "Repository Remote(s):"
                        git remote -v
                        echo "Current Git Branch:"
                        git rev-parse --abbrev-ref HEAD
                        echo "Latest Commit:"
                        git log -1 --pretty=format:"%h - %an (%ad): %s%n"
                        echo "Checkout Status:"
                        git status --short --branch
                    '''
                }
            }
        }

        // =====================================================================
        // STAGE 2: CODE BUILD STAGE [3 Marks] — Uses Docker as the Build Agent
        // =====================================================================
        stage('2. Code Build') {
            steps {
                script {
                    echo '=== STAGE 2: RESOLVING DEPENDENCIES & BUILDING MICROSERVICES IN DOCKER ==='
                    docker.image('python:3.11-slim').inside('-u 0:0') {
                        sh '''
                            set -e
                            for svc in intel-service scanner-service web-portal; do
                                echo ">>> Building and validating ${svc} inside Docker build agent..."
                                python -m venv /tmp/venv-${svc}
                                /tmp/venv-${svc}/bin/pip install --no-cache-dir -r services/${svc}/requirements.txt
                                /tmp/venv-${svc}/bin/python -m py_compile services/${svc}/*.py
                                rm -rf /tmp/venv-${svc}
                                echo ">>> ${svc} build verification PASSED."
                            done
                        '''
                    }
                }
            }
        }

        // =====================================================================
        // STAGE 3: CODE UNIT TESTING STAGE [4 Marks]
        // =====================================================================
        stage('3. Code Unit Testing') {
            steps {
                script {
                    echo '=== STAGE 3: RUNNING PYTEST UNIT TESTS FOR ALL MICROSERVICES ==='
                    sh 'mkdir -p reports'
                    docker.image('python:3.11-slim').inside('-u 0:0') {
                        sh '''
                            set -e
                            for svc in intel-service scanner-service web-portal; do
                                echo ">>> Executing unit tests for ${svc}..."
                                python -m venv /tmp/test-venv-${svc}
                                /tmp/test-venv-${svc}/bin/pip install --no-cache-dir -r services/${svc}/requirements.txt
                                /tmp/test-venv-${svc}/bin/pytest -v services/${svc}/tests \
                                    --junitxml="reports/unit-${svc}.xml"
                                rm -rf /tmp/test-venv-${svc}
                            done
                            chmod -R a+rwX reports
                        '''
                    }
                }
            }
            post {
                always {
                    junit allowEmptyResults: false, testResults: 'reports/unit-*.xml'
                }
            }
        }

        // =====================================================================
        // STAGE 4: DOCKER IMAGE CREATION & PUSH STAGE [4 Marks]
        // =====================================================================
        stage('4. Docker Image Creation & Push') {
            steps {
                script {
                    echo '=== STAGE 4: BUILDING, TAGGING & PUSHING DOCKER IMAGES ==='
                    sh '''
                        set -e
                        docker build -t "${INTEL_IMAGE}:${IMAGE_TAG}"   -t "${INTEL_IMAGE}:latest"   services/intel-service
                        docker build -t "${SCANNER_IMAGE}:${IMAGE_TAG}" -t "${SCANNER_IMAGE}:latest" services/scanner-service
                        docker build -t "${PORTAL_IMAGE}:${IMAGE_TAG}"  -t "${PORTAL_IMAGE}:latest"  services/web-portal

                        echo "${DOCKERHUB_CREDS_PSW}" | docker login -u "${DOCKERHUB_CREDS_USR}" --password-stdin

                        docker push "${INTEL_IMAGE}:${IMAGE_TAG}"
                        docker push "${INTEL_IMAGE}:latest"
                        docker push "${SCANNER_IMAGE}:${IMAGE_TAG}"
                        docker push "${SCANNER_IMAGE}:latest"
                        docker push "${PORTAL_IMAGE}:${IMAGE_TAG}"
                        docker push "${PORTAL_IMAGE}:latest"
                        docker logout
                    '''
                }
            }
        }

        // =====================================================================
        // STAGE 5: FUNCTIONAL TESTING STAGE (SELENIUM WEBDRIVER) [6 Marks]
        // =====================================================================
        stage('5. Functional Testing (Selenium)') {
            steps {
                script {
                    echo '=== STAGE 5: EXECUTING SELENIUM WEBDRIVER E2E TESTS ==='
                    sh 'mkdir -p reports screenshots'
                    try {
                        sh '''
                            set -e
                            DOCKERHUB_USER="${DOCKERHUB_USER}" \
                            IMAGE_TAG="${IMAGE_TAG}" \
                            APP_VERSION="${APP_VERSION}-b${BUILD_NUMBER}" \
                            docker compose -p warden-staging -f docker-compose.test.yml up -d

                            echo "Waiting for staging services and Selenium WebDriver..."
                            sleep 12

                            docker run --rm \
                                --network warden-staging_default \
                                -v "${WORKSPACE}:/workspace" \
                                -w /workspace \
                                -e APP_BASE_URL="http://web-portal:5000" \
                                -e SELENIUM_REMOTE_URL="http://selenium:4444/wd/hub" \
                                -e SCREENSHOT_DIR="/workspace/screenshots" \
                                -e CAPTURE_ALL_SCREENSHOTS="1" \
                                python:3.11-slim bash -c '
                                    pip install --no-cache-dir -r tests/functional/requirements.txt
                                    pytest -v tests/functional/test_e2e_workflows.py \
                                        --junitxml=/workspace/reports/functional-tests.xml
                                    TEST_EXIT=$?
                                    chmod -R a+rwX /workspace/reports /workspace/screenshots || true
                                    exit ${TEST_EXIT}
                                '
                        '''
                    } finally {
                        sh 'docker compose -p warden-staging -f docker-compose.test.yml down -v || true'
                    }
                }
            }
            post {
                always {
                    junit allowEmptyResults: true, testResults: 'reports/functional-tests.xml'
                    archiveArtifacts artifacts: 'screenshots/*.png', allowEmptyArchive: true
                }
            }
        }

        // =====================================================================
        // STAGE 6: KUBERNETES DEPLOYMENT STAGE (MINIKUBE) [15 Marks]
        // =====================================================================
        stage('6. Kubernetes Deployment (Minikube)') {
            steps {
                script {
                    echo '=== STAGE 6: DEPLOYING MICROSERVICES, PV/PVC & HPA TO MINIKUBE ==='
                    sh '''
                        set -e
                        rm -rf k8s-rendered && cp -r k8s k8s-rendered

                        # Substitute pushed DockerHub images, build tag, and release version
                        sed -i "s|docker.io/wardenlocal/|${DOCKERHUB_USER}/|g" k8s-rendered/*.yaml
                        sed -i "s|:latest|:${IMAGE_TAG}|g" k8s-rendered/04-intel-service.yaml k8s-rendered/05-scanner-service.yaml k8s-rendered/06-web-portal.yaml
                        sed -i "s|imagePullPolicy: IfNotPresent|imagePullPolicy: Always|g" k8s-rendered/*.yaml
                        sed -i "s|APP_VERSION: \\"v1.0.0\\"|APP_VERSION: \\"${APP_VERSION}-b${BUILD_NUMBER}\\"|g" k8s-rendered/01-config-secrets.yaml

                        kubectl apply -f k8s-rendered/00-namespace.yaml
                        kubectl apply -f k8s-rendered/01-config-secrets.yaml
                        kubectl apply -f k8s-rendered/02-postgres-pv-pvc.yaml
                        kubectl apply -f k8s-rendered/03-postgres-deployment.yaml
                        kubectl rollout status deployment/postgres -n warden-secops --timeout=180s

                        kubectl apply -f k8s-rendered/04-intel-service.yaml
                        kubectl apply -f k8s-rendered/05-scanner-service.yaml
                        kubectl apply -f k8s-rendered/06-web-portal.yaml

                        if [ "${ENABLE_HPA}" = "true" ]; then
                            kubectl apply -f k8s-rendered/07-hpa.yaml
                        else
                            kubectl delete -f k8s-rendered/07-hpa.yaml --ignore-not-found
                        fi

                        kubectl rollout status deployment/intel-service -n warden-secops --timeout=180s
                        kubectl rollout status deployment/scanner-service -n warden-secops --timeout=180s
                        kubectl rollout status deployment/web-portal -n warden-secops --timeout=180s

                        echo "=== KUBERNETES DEPLOYMENT VERIFICATION ==="
                        kubectl get all,pv,pvc,hpa -n warden-secops
                    '''
                }
            }
        }

        // =====================================================================
        // STAGE 7: PROMETHEUS & GRAFANA MONITORING STAGE [12 Marks]
        // =====================================================================
        stage('7. Prometheus & Grafana Monitoring') {
            steps {
                script {
                    echo '=== STAGE 7: DEPLOYING PROMETHEUS, KUBE-STATE-METRICS & GRAFANA ==='
                    sh '''
                        set -e
                        kubectl apply -f monitoring/00-namespace.yaml
                        kubectl apply -f monitoring/01-kube-state-metrics.yaml
                        kubectl apply -f monitoring/02-prometheus-config.yaml
                        kubectl apply -f monitoring/03-prometheus-deployment.yaml
                        kubectl apply -f monitoring/04-grafana-provisioning.yaml
                        kubectl apply -f monitoring/05-grafana-deployment.yaml

                        kubectl rollout status deployment/kube-state-metrics -n monitoring --timeout=180s
                        kubectl rollout status deployment/prometheus -n monitoring --timeout=180s
                        kubectl rollout status deployment/grafana -n monitoring --timeout=180s

                        echo "=== MONITORING STACK STATUS ==="
                        kubectl get pods,svc -n monitoring

                        MINIKUBE_IP=$(minikube ip 2>/dev/null || echo "NODE_IP")
                        echo "WARDEN Web Portal: http://${MINIKUBE_IP}:30080"
                        echo "Prometheus UI:     http://${MINIKUBE_IP}:30090"
                        echo "Grafana UI:        http://${MINIKUBE_IP}:30300  (admin / warden123)"
                    '''
                }
            }
        }

        // =====================================================================
        // STAGE 8: DELAYED CLEANUP STAGE [3 Marks]
        // =====================================================================
        stage('8. Cleanup') {
            when {
                expression { return (params.RUN_CLEANUP == null ? true : params.RUN_CLEANUP) == true }
            }
            steps {
                script {
                    int delaySec = (params.CLEANUP_DELAY_SECONDS ?: '300').toInteger()
                    echo "=== STAGE 8: WAITING ${delaySec}s FOR APPLICATION & MONITORING VERIFICATION ==="
                    sleep(time: delaySec, unit: 'SECONDS')

                    echo '=== CLEANING UP KUBERNETES APPLICATION & MONITORING RESOURCES ==='
                    sh '''
                        kubectl delete -f monitoring/ --ignore-not-found || true
                        kubectl delete namespace monitoring --ignore-not-found --timeout=120s || true

                        kubectl delete -f k8s-rendered/ --ignore-not-found || true
                        kubectl delete namespace warden-secops --ignore-not-found --timeout=120s || true
                        kubectl delete pv warden-postgres-pv --ignore-not-found || true

                        echo '=== REMOVING ONLY WARDEN APPLICATION CONTAINERS & LOCAL IMAGES ==='
                        # Safe filter: NEVER touches the Minikube Docker container or unrelated host containers
                        APP_CONTAINERS=$(docker ps -aq --filter "label=com.warden.project=warden-secops")
                        if [ -n "${APP_CONTAINERS}" ]; then
                            docker rm -f ${APP_CONTAINERS} || true
                        fi

                        docker rmi -f \
                            "${INTEL_IMAGE}:${IMAGE_TAG}"   "${INTEL_IMAGE}:latest" \
                            "${SCANNER_IMAGE}:${IMAGE_TAG}" "${SCANNER_IMAGE}:latest" \
                            "${PORTAL_IMAGE}:${IMAGE_TAG}"  "${PORTAL_IMAGE}:latest" || true
                    '''
                }
            }
        }
    }

    post {
        success {
            echo "WARDEN CI/CD Pipeline #${env.BUILD_NUMBER} completed successfully."
        }
        failure {
            echo "WARDEN CI/CD Pipeline #${env.BUILD_NUMBER} FAILED. Subsequent stages were halted."
        }
    }
}
