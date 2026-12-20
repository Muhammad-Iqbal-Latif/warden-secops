#!/usr/bin/env bash
# ==============================================================================
# WARDEN SecOps — AWS EC2 Ubuntu 22.04/24.04 Bootstrap Script
# Recommended Instance: t3.large (2 vCPU, 8 GB RAM, 30 GB gp3 EBS)
# Installs: Docker, Docker Compose, Java 17, Jenkins, kubectl, Minikube, Locust
# ==============================================================================
set -euo pipefail

echo ">>> [1/6] Updating system packages..."
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl gnupg lsb-release git python3-pip python3-venv fontconfig

echo ">>> [2/6] Installing Docker Engine & Docker Compose plugin..."
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update -y
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"

echo ">>> [3/6] Installing Java 21 & Jenkins..."
sudo apt-get install -y openjdk-21-jre
sudo mkdir -p /etc/apt/keyrings
sudo wget -O /etc/apt/keyrings/jenkins-keyring.asc \
  https://pkg.jenkins.io/debian-stable/jenkins.io-2026.key
echo "deb [signed-by=/etc/apt/keyrings/jenkins-keyring.asc] https://pkg.jenkins.io/debian-stable binary/" | \
  sudo tee /etc/apt/sources.list.d/jenkins.list > /dev/null
sudo apt-get update -y
sudo apt-get install -y jenkins
sudo usermod -aG docker jenkins
sudo systemctl enable --now jenkins

echo ">>> [4/6] Installing kubectl & Minikube..."
KUBE_VER=$(curl -L -s https://dl.k8s.io/release/stable.txt)
curl -LO "https://dl.k8s.io/release/${KUBE_VER}/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
rm -f kubectl

curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube
rm -f minikube-linux-amd64

echo ">>> [5/6] Installing Locust for load testing..."
python3 -m venv "$HOME/locust-venv"
"$HOME/locust-venv/bin/pip" install --upgrade pip locust

echo ">>> [6/6] Starting Minikube as ubuntu/current user & exporting kubeconfig to Jenkins..."
# Note: Run the two lines below after re-logging in (or via sg docker) so docker group takes effect:
sg docker -c "minikube start --driver=docker --cpus=2 --memory=3600mb"
sg docker -c "minikube addons enable metrics-server"

# Flatten kubeconfig with embedded certs so the 'jenkins' user can run kubectl seamlessly
sudo mkdir -p /var/lib/jenkins/.kube
kubectl config view --raw --flatten | sudo tee /var/lib/jenkins/.kube/config > /dev/null
sudo chown -R jenkins:jenkins /var/lib/jenkins/.kube
sudo chmod 600 /var/lib/jenkins/.kube/config
sudo systemctl restart jenkins

echo ""
echo "=============================================================================="
echo "BOOTSTRAP COMPLETE!"
echo "Waiting for Jenkins initial admin password..."
for i in $(seq 1 30); do
  if sudo test -f /var/lib/jenkins/secrets/initialAdminPassword; then
    break
  fi
  sleep 2
done
echo "Initial Jenkins Admin Password:"
sudo cat /var/lib/jenkins/secrets/initialAdminPassword
echo ""
echo "Next steps:"
echo "  1. Open Jenkins: http://<EC2-PUBLIC-IP>:8080"
echo "  2. Install plugins: Git, Pipeline, Docker Pipeline, JUnit, Credentials Binding"
echo "  3. Add DockerHub credentials with ID: dockerhub-creds"
echo "  4. To expose Minikube NodePorts (30080, 30090, 30300) on EC2 Public IP, run:"
echo "     kubectl port-forward --address 0.0.0.0 svc/web-portal -n warden-secops 30080:5000 &"
echo "     kubectl port-forward --address 0.0.0.0 svc/prometheus -n monitoring 30090:9090 &"
echo "     kubectl port-forward --address 0.0.0.0 svc/grafana -n monitoring 30300:3000 &"
echo "=============================================================================="
